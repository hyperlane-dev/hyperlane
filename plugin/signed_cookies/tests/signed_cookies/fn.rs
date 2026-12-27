use super::*;

fn to_hex(bytes: &[u8]) -> String {
    let mut out: String = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        let hi: u8 = byte >> 4;
        let lo: u8 = byte & 0x0f;
        let to_ch: fn(u8) -> char = |n: u8| -> char {
            if n < 10 {
                (b'0' + n) as char
            } else {
                (b'a' + (n - 10)) as char
            }
        };
        out.push(to_ch(hi));
        out.push(to_ch(lo));
    }
    out
}

fn make_ctx(path: &str, cookie_header: Option<&str>) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path(path.to_owned());
    if let Some(raw) = cookie_header {
        let mut values: VecDeque<String> = VecDeque::with_capacity(1);
        values.push_back(raw.to_owned());
        ctx.get_mut_request()
            .get_mut_headers()
            .insert(COOKIE.to_owned(), values);
    }
    ctx
}

#[test]
fn test_sha256_and_rfc4231_hmac_vectors_and_constant_time_eq() {
    let abc_digest: [u8; 32] = sha256_bytes(b"abc");
    assert_eq!(
        to_hex(&abc_digest),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let long_input: [u8; 60] = [b'a'; 60];
    let mut streamed: Sha256State = Sha256State::new();
    streamed.update(&long_input[..10]);
    streamed.update(&long_input[10..]);
    let direct_long: [u8; 32] = sha256_bytes(&long_input);
    assert_eq!(streamed.finalize(), direct_long);
    let multi_block: [u8; 140] = [b'z'; 140];
    let mut streamed_mb: Sha256State = Sha256State::new();
    streamed_mb.update(&multi_block[..5]);
    streamed_mb.update(&multi_block[5..135]);
    streamed_mb.update(&multi_block[135..]);
    assert_eq!(streamed_mb.finalize(), sha256_bytes(&multi_block));
    let exact_block: [u8; 64] = [b'b'; 64];
    let mut exact_state: Sha256State = Sha256State::new();
    exact_state.update(&exact_block);
    assert_eq!(exact_state.finalize(), sha256_bytes(&exact_block));
    let case1_key: [u8; 20] = [0x0b; 20];
    let case1_mac: [u8; 32] = hmac_sha256_raw(&case1_key, b"Hi There");
    assert_eq!(
        to_hex(&case1_mac),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    let case2_mac: [u8; 32] = hmac_sha256_raw(b"Jefe", b"what do ya want for nothing?");
    assert_eq!(
        to_hex(&case2_mac),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    let case6_key: [u8; 131] = [0xaa; 131];
    let case6_mac: [u8; 32] = hmac_sha256_raw(
        &case6_key,
        b"Test Using Larger Than Block-Size Key - Hash Key First",
    );
    assert_eq!(
        to_hex(&case6_mac),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );
    assert!(constant_time_eq(b"abcdef", b"abcdef"));
    assert!(!constant_time_eq(b"abcdef", b"abcdeg"));
    assert!(!constant_time_eq(b"abcdef", b"abcde"));
    let mut stack_buf: [u8; 20] = [0u8; 20];
    assert_eq!(format_u64_stack(0, &mut stack_buf), "0");
    assert_eq!(
        format_u64_stack(1_700_000_000, &mut stack_buf),
        "1700000000"
    );
    assert_eq!(parse_u64_strict(b""), None);
    assert_eq!(parse_u64_strict(b"12a4"), None);
    assert_eq!(parse_u64_strict(b"999999999999999999999999"), None);
    assert_eq!(parse_u64_strict(b"42"), Some(42));
}

#[test]
fn test_simd_cookie_helpers_and_validation_edges() {
    let long_semi: &[u8] = b"aaaaaaaaaaaaaaaaaaaaaaaa;bbbbbbbbbbbbbbbbbbbb";
    assert_eq!(find_semi_or_eq(long_semi), Some((24, b';')));
    assert_eq!(find_semicolon(long_semi), Some(24));
    let long_eq: &[u8] = b"aaaaaaaaaaaaaaaaaaaaaaaa=bbbbbbbbbbbbbbbbbbbb";
    assert_eq!(find_semi_or_eq(long_eq), Some((24, b'=')));
    assert_eq!(find_semicolon(long_eq), None);
    let long_clean: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    assert_eq!(find_semi_or_eq(long_clean), None);
    assert_eq!(find_semicolon(long_clean), None);
    assert_eq!(find_semi_or_eq(b"a=1"), Some((1, b'=')));
    assert_eq!(find_semi_or_eq(b"a;1"), Some((1, b';')));
    assert_eq!(find_semicolon(b"abc;def"), Some(3));
    assert!(!is_valid_cookie_name(""));
    assert!(is_valid_cookie_name("session_id_0123456789_abcdef"));
    assert!(is_valid_cookie_name("name.with!tilde~"));
    assert!(!is_valid_cookie_name("bad_name_0123456789=tail"));
    assert!(!is_valid_cookie_name("bad name"));
    assert!(is_valid_cookie_value(
        "clean_cookie_value_0123456789_abcdef"
    ));
    assert!(!is_valid_cookie_value(
        "bad_cookie_value_0123456789;injected"
    ));
    assert!(!is_valid_cookie_value("short\x01bad"));
    assert!(!is_valid_cookie_value("short,bad"));
    assert!(!is_valid_kid(""));
    assert!(!is_valid_kid("k.1"));
    assert!(!is_valid_kid(&"a".repeat(33)));
    assert!(is_valid_kid("key_2026-01"));
    assert!(matches_segment_prefix("/anything", "/"));
    assert!(matches_segment_prefix("/api", "/api"));
    assert!(matches_segment_prefix("/api/v1", "/api"));
    assert!(!matches_segment_prefix("/apiv2", "/api"));
    assert!(!matches_segment_prefix("/other", "/api"));
    assert_eq!(normalize_route_prefix("/").unwrap(), "/");
    assert_eq!(normalize_route_prefix("/api///").unwrap(), "/api");
    assert!(normalize_route_prefix("api").is_err());
    assert!(parse_signed_envelope("v2.k1.100.val.sig").is_none());
    assert!(parse_signed_envelope("v1.k1").is_none());
    assert!(parse_signed_envelope("v1..100.val.sig").is_none());
    assert!(parse_signed_envelope("v1.k1.100").is_none());
    assert!(parse_signed_envelope("v1.k1.abc.val.sig").is_none());
    assert!(parse_signed_envelope("v1.k1.100.no_dot_here").is_none());
    assert!(parse_signed_envelope("v1.k1.100.val.short").is_none());
}

#[test]
fn test_config_validation_error_display_and_status_labels() {
    let empty_err: SignedCookiesError = SignedCookiesEngine::new(SignedCookiesConfig::default())
        .err()
        .unwrap();
    assert_eq!(empty_err, SignedCookiesError::EmptyKeyRing);
    assert!(empty_err.to_string().contains("at least one key"));
    let bad_kid_err: SignedCookiesError = SignedCookiesEngine::new(
        SignedCookiesConfig::with_active_key("bad.kid", b"0123456789abcdef"),
    )
    .err()
    .unwrap();
    assert_eq!(
        bad_kid_err,
        SignedCookiesError::InvalidKeyId("bad.kid".to_owned())
    );
    assert!(bad_kid_err.to_string().contains("bad.kid"));
    let weak_err: SignedCookiesError =
        SignedCookiesEngine::new(SignedCookiesConfig::with_active_key("k1", b"short"))
            .err()
            .unwrap();
    assert_eq!(weak_err, SignedCookiesError::WeakSecretKey("k1".to_owned()));
    assert!(weak_err.to_string().contains("k1"));
    let dup_err: SignedCookiesError = SignedCookiesEngine::new(
        SignedCookiesConfig::with_active_key("k1", b"0123456789abcdef")
            .with_verification_key(SigningKeyConfig::from_secret("k1", b"fedcba9876543210")),
    )
    .err()
    .unwrap();
    assert_eq!(dup_err, SignedCookiesError::DuplicateKeyId("k1".to_owned()));
    assert!(dup_err.to_string().contains("k1"));
    let mut missing_active_cfg: SignedCookiesConfig =
        SignedCookiesConfig::with_active_key("k1", b"0123456789abcdef");
    missing_active_cfg.set_active_kid("k9".to_owned());
    let missing_err: SignedCookiesError =
        SignedCookiesEngine::new(missing_active_cfg).err().unwrap();
    assert_eq!(
        missing_err,
        SignedCookiesError::ActiveKeyNotFound("k9".to_owned())
    );
    assert!(missing_err.to_string().contains("k9"));
    let bad_exact: SignedCookiesError = SignedCookiesEngine::new(
        SignedCookiesConfig::with_active_key("k1", b"0123456789abcdef")
            .with_exclude_path("healthz"),
    )
    .err()
    .unwrap();
    assert_eq!(
        bad_exact,
        SignedCookiesError::InvalidPath("healthz".to_owned())
    );
    assert!(bad_exact.to_string().contains("healthz"));
    let bad_prefix: SignedCookiesError = SignedCookiesEngine::new(
        SignedCookiesConfig::with_active_key("k1", b"0123456789abcdef")
            .with_exclude_prefix("public"),
    )
    .err()
    .unwrap();
    assert_eq!(
        bad_prefix,
        SignedCookiesError::InvalidPath("public".to_owned())
    );
    assert!(
        SignedCookiesError::InvalidCookieName("x".to_owned())
            .to_string()
            .contains('x')
    );
    assert!(
        SignedCookiesError::InvalidCookieValue
            .to_string()
            .contains("cookie value")
    );
    assert!(
        SignedCookiesError::PrefixInvariantViolation("__Host-a".to_owned())
            .to_string()
            .contains("__Host-a")
    );
    assert!(
        SignedCookiesError::AlreadyInitialized
            .to_string()
            .contains("already")
    );
    assert_eq!(CookieVerifyStatus::Valid.as_str(), "valid");
    assert_eq!(
        CookieVerifyStatus::ValidNeedsRotation.as_str(),
        "valid_needs_rotation"
    );
    assert_eq!(CookieVerifyStatus::Tampered.as_str(), "tampered");
    assert_eq!(CookieVerifyStatus::Expired.as_str(), "expired");
    assert_eq!(CookieVerifyStatus::UnknownKey.as_str(), "unknown_key");
    assert_eq!(CookieVerifyStatus::Malformed.as_str(), "malformed");
}

#[test]
fn test_sign_verify_rotation_expiration_and_large_keyring() {
    let mut cfg: SignedCookiesConfig =
        SignedCookiesConfig::with_active_key("k10", b"active-secret-key-00000000000010")
            .with_max_age_secs(Some(300))
            .with_clock_skew_secs(10);
    for idx in 1..=9usize {
        let kid: String = format!("k{idx}");
        let secret: Vec<u8> = format!("retired-secret-key-000000000000{idx}").into_bytes();
        let mut key: SigningKeyConfig = SigningKeyConfig::from_secret(kid, secret);
        if idx == 1 {
            key = key.with_max_age_secs(60);
        }
        cfg = cfg.with_verification_key(key);
    }
    let engine: SignedCookiesEngine = SignedCookiesEngine::new(cfg).unwrap();
    assert_eq!(
        engine.sign_cookie_value("", "abc"),
        Err(SignedCookiesError::InvalidCookieName(String::new()))
    );
    assert_eq!(
        engine.sign_cookie_value("sid", "bad;val"),
        Err(SignedCookiesError::InvalidCookieValue)
    );
    let signed_now: String = engine.sign_cookie_value("sid", "user.42").unwrap();
    let verified_now: VerifiedCookie = engine.verify_cookie_value("sid", &signed_now).unwrap();
    assert_eq!(verified_now.get_name(), "sid");
    assert_eq!(verified_now.get_value(), "user.42");
    assert_eq!(verified_now.get_kid(), "k10");
    assert!(!verified_now.get_rotation_needed());
    assert_eq!(
        engine.verify_cookie_value("other_cookie", &signed_now),
        Err(CookieVerifyStatus::Tampered)
    );
    let mut tampered: String = signed_now.clone();
    let last: char = tampered.pop().unwrap();
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    assert_eq!(
        engine.verify_cookie_value("sid", &tampered),
        Err(CookieVerifyStatus::Tampered)
    );
    let signed_at: String = engine.sign_cookie_value_at("sid", "u1", 1000).unwrap();
    assert!(
        engine
            .verify_cookie_value_at("sid", &signed_at, 1310)
            .is_ok()
    );
    assert_eq!(
        engine.verify_cookie_value_at("sid", &signed_at, 1311),
        Err(CookieVerifyStatus::Expired)
    );
    assert_eq!(
        engine.verify_cookie_value_at("sid", &signed_at, 989),
        Err(CookieVerifyStatus::Expired)
    );
    let old_engine: SignedCookiesEngine = SignedCookiesEngine::new(
        SignedCookiesConfig::with_active_key("k1", b"retired-secret-key-0000000000001"),
    )
    .unwrap();
    let old_signed: String = old_engine
        .sign_cookie_value_at("sid", "legacy", 1000)
        .unwrap();
    let rotated: VerifiedCookie = engine
        .verify_cookie_value_at("sid", &old_signed, 1050)
        .unwrap();
    assert!(rotated.get_rotation_needed());
    assert_eq!(rotated.get_kid(), "k1");
    assert_eq!(rotated.get_issued_at(), 1000);
    assert_eq!(
        engine.verify_cookie_value_at("sid", &old_signed, 1071),
        Err(CookieVerifyStatus::Expired)
    );
    let unknown_engine: SignedCookiesEngine = SignedCookiesEngine::new(
        SignedCookiesConfig::with_active_key("k99", b"unknown-secret-key-0000000000099"),
    )
    .unwrap();
    let unknown_signed: String = unknown_engine
        .sign_cookie_value_at("sid", "x", 1000)
        .unwrap();
    assert_eq!(
        engine.verify_cookie_value_at("sid", &unknown_signed, 1000),
        Err(CookieVerifyStatus::UnknownKey)
    );
    assert_eq!(
        engine.verify_cookie_value_at("sid", "plain_unsigned", 1000),
        Err(CookieVerifyStatus::Malformed)
    );
    let small_ring: SignedCookiesEngine = SignedCookiesEngine::new(
        SignedCookiesConfig::with_active_key("k1", b"small-secret-key-000000000000001"),
    )
    .unwrap();
    assert_eq!(
        small_ring.verify_cookie_value_at("sid", &unknown_signed, 1000),
        Err(CookieVerifyStatus::UnknownKey)
    );
}

#[test]
fn test_prefix_invariants_and_set_cookie_signing() {
    let base_cfg: SignedCookiesConfig =
        SignedCookiesConfig::with_active_key("k1", b"prefix-secret-key-00000000000001");
    let validate_eng: SignedCookiesEngine = SignedCookiesEngine::new(
        base_cfg
            .clone()
            .with_prefix_enforcement(PrefixEnforcement::Validate),
    )
    .unwrap();
    assert_eq!(
        validate_eng.sign_set_cookie_header("no_equals_sign"),
        Err(SignedCookiesError::InvalidCookieValue)
    );
    assert_eq!(
        validate_eng.sign_set_cookie_header("=val"),
        Err(SignedCookiesError::InvalidCookieName(String::new()))
    );
    assert!(
        validate_eng
            .sign_set_cookie_header("__Secure-tok=abc; Path=/")
            .is_err()
    );
    assert!(
        validate_eng
            .sign_set_cookie_header("__Secure-tok=abc; Secure; Path=/")
            .is_ok()
    );
    assert!(
        validate_eng
            .sign_set_cookie_header("__Host-tok=abc; Secure; Path=/sub")
            .is_err()
    );
    assert!(
        validate_eng
            .sign_set_cookie_header("__Host-tok=abc; Secure; Path=/; Domain=example.com")
            .is_err()
    );
    let host_ok: String = validate_eng
        .sign_set_cookie_header("__Host-tok=abc; Secure; Path=/; HttpOnly")
        .unwrap();
    assert!(host_ok.starts_with("__Host-tok=v1.k1."));
    let host_again: String = validate_eng.sign_set_cookie_header(&host_ok).unwrap();
    assert_eq!(host_again, host_ok);
    let cleared: String = validate_eng
        .sign_set_cookie_header("__Host-tok=; Secure; Path=/; Max-Age=0")
        .unwrap();
    assert_eq!(cleared, "__Host-tok=; Secure; Path=/; Max-Age=0");
    let harden_eng: SignedCookiesEngine = SignedCookiesEngine::new(
        base_cfg
            .clone()
            .with_prefix_enforcement(PrefixEnforcement::AutoHarden),
    )
    .unwrap();
    let hardened_host: String = harden_eng
        .sign_set_cookie_header("__Host-sid=val; Path=/sub; Domain=bad.com; HttpOnly; ;")
        .unwrap();
    assert!(hardened_host.contains("; HttpOnly"));
    assert!(hardened_host.contains("; Secure"));
    assert!(hardened_host.contains("; Path=/"));
    assert!(!hardened_host.contains("Domain="));
    assert!(!hardened_host.contains("/sub"));
    let hardened_secure: String = harden_eng
        .sign_set_cookie_header("__Secure-sid=val")
        .unwrap();
    assert!(hardened_secure.ends_with("; Secure"));
    let hardened_secure_attrs: String = harden_eng
        .sign_set_cookie_header("__Secure-sid=val; Domain=example.com; Path=/sub; Secure")
        .unwrap();
    assert!(hardened_secure_attrs.contains("Domain=example.com"));
    assert!(hardened_secure_attrs.contains("Path=/sub"));
    assert!(hardened_secure_attrs.contains("Secure"));
    let hardened_host_root: String = harden_eng
        .sign_set_cookie_header("__Host-root=val; Path=/; Secure")
        .unwrap();
    assert!(hardened_host_root.contains("Path=/"));
    let rotate_sc_eng: SignedCookiesEngine = SignedCookiesEngine::new(
        SignedCookiesConfig::with_active_key("k2", b"prefix-secret-key-00000000000002")
            .with_verification_key(SigningKeyConfig::from_secret(
                "k1",
                b"prefix-secret-key-00000000000001",
            )),
    )
    .unwrap();
    let old_sc_val: String = validate_eng.sign_cookie_value("sid", "abc").unwrap();
    let resigned_sc: String = rotate_sc_eng
        .sign_set_cookie_header(&format!("sid={old_sc_val}; Path=/"))
        .unwrap();
    assert!(resigned_sc.starts_with("sid=v1.k2."));
    let disabled_eng: SignedCookiesEngine =
        SignedCookiesEngine::new(base_cfg.with_prefix_enforcement(PrefixEnforcement::Disabled))
            .unwrap();
    let raw_host: String = disabled_eng
        .sign_set_cookie_header("__Host-sid=val")
        .unwrap();
    assert!(!raw_host.contains("Secure"));
}

#[test]
fn test_scopes_tamper_policies_rotation_and_modes() {
    let old_eng: SignedCookiesEngine = SignedCookiesEngine::new(
        SignedCookiesConfig::with_active_key("k1", b"retired-key-material-00000000001"),
    )
    .unwrap();
    let cfg: SignedCookiesConfig =
        SignedCookiesConfig::with_active_key("k2", b"active-key-material-000000000002")
            .with_verification_key(SigningKeyConfig::from_secret(
                "k1",
                b"retired-key-material-00000000001",
            ))
            .with_max_age_secs(Some(3600))
            .with_scope(CookieScope::DenyList(vec!["theme".to_owned()]))
            .with_forward_headers(true)
            .with_exclude_path("/healthz")
            .with_exclude_prefix("/public");
    let engine: SignedCookiesEngine = SignedCookiesEngine::new(cfg).unwrap();
    assert!(engine.is_cookie_governed("sid"));
    assert!(!engine.is_cookie_governed("theme"));
    let allow_eng: SignedCookiesEngine = SignedCookiesEngine::new(
        SignedCookiesConfig::with_active_key("k2", b"active-key-material-000000000002")
            .with_scope(CookieScope::AllowList(vec!["sid".to_owned()])),
    )
    .unwrap();
    assert!(allow_eng.is_cookie_governed("sid"));
    assert!(!allow_eng.is_cookie_governed("other"));
    let prefix_eng: SignedCookiesEngine = SignedCookiesEngine::new(
        SignedCookiesConfig::with_active_key("k2", b"active-key-material-000000000002")
            .with_scope(CookieScope::Prefixes(vec!["__Host-".to_owned()])),
    )
    .unwrap();
    assert!(prefix_eng.is_cookie_governed("__Host-sid"));
    assert!(!prefix_eng.is_cookie_governed("sid"));
    let mut skipped_path_ctx: Context = make_ctx("/healthz", Some("sid=bad"));
    assert!(engine.verify_request(&mut skipped_path_ctx));
    assert_eq!(engine.sign_response(&mut skipped_path_ctx), 0);
    let mut skipped_prefix_ctx: Context = make_ctx("/public/logo.png", Some("sid=bad"));
    assert!(engine.verify_request(&mut skipped_prefix_ctx));
    let mut no_cookie_ctx: Context = make_ctx("/app", None);
    assert!(engine.verify_request(&mut no_cookie_ctx));
    assert_eq!(engine.sign_response(&mut no_cookie_ctx), 0);
    let old_sid: String = old_eng.sign_cookie_value("sid", "u1").unwrap();
    let old_pref: String = old_eng.sign_cookie_value("__Host-pref", "en").unwrap();
    let active_tok: String = engine.sign_cookie_value("tok", "t1").unwrap();
    let expired_tok: String = engine.sign_cookie_value_at("exp_c", "e1", 100).unwrap();
    let mut empty_cookie_vec_ctx: Context = make_ctx("/app", None);
    empty_cookie_vec_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(COOKIE.to_owned(), VecDeque::new());
    assert!(engine.verify_request(&mut empty_cookie_vec_ctx));
    let many_cookies: String = (0..135usize)
        .map(|idx: usize| format!("c{idx}=val{idx}"))
        .collect::<Vec<String>>()
        .join("; ");
    let mut capped_ctx: Context = make_ctx("/app", Some(&many_cookies));
    assert!(engine.verify_request(&mut capped_ctx));
    assert_eq!(
        SignedCookiesPlugin::get_report(&capped_ctx)
            .unwrap()
            .get_rejected()
            .len(),
        MAX_COOKIES_PER_REQUEST
    );
    let mut active_only_ctx: Context = make_ctx("/app", Some(&format!("tok={active_tok}")));
    assert!(engine.verify_request(&mut active_only_ctx));
    assert_eq!(
        active_only_ctx
            .get_request()
            .try_get_header_front(HEADER_SIGNED_COOKIES_VERIFIED),
        Some("tok".to_owned())
    );
    assert!(
        active_only_ctx
            .get_request()
            .try_get_header_front(HEADER_SIGNED_COOKIES_ROTATED)
            .is_none()
    );
    active_only_ctx
        .get_mut_response()
        .add_header("x-unrelated", "1")
        .add_header(SET_COOKIE, "fresh=ok; Path=/");
    assert_eq!(engine.sign_response(&mut active_only_ctx), 1);
    let mut rot_only_ctx: Context = make_ctx("/app", Some(&format!("sid={old_sid}")));
    assert!(engine.verify_request(&mut rot_only_ctx));
    assert_eq!(engine.sign_response(&mut rot_only_ctx), 1);
    let mut monitor_unwrap_ctx: Context = make_ctx("/app", Some(&format!("tok={active_tok}")));
    let monitor_unwrap_eng: SignedCookiesEngine = SignedCookiesEngine::new(
        SignedCookiesConfig::with_active_key("k2", b"active-key-material-000000000002")
            .with_mode(SignedCookiesMode::Monitor)
            .with_unwrap_verified_cookies(true),
    )
    .unwrap();
    assert!(monitor_unwrap_eng.verify_request(&mut monitor_unwrap_ctx));
    assert_eq!(monitor_unwrap_eng.sign_response(&mut monitor_unwrap_ctx), 0);
    let mut trailing_no_eq_ctx: Context = make_ctx("/app", Some("trailing_no_eq"));
    assert!(engine.verify_request(&mut trailing_no_eq_ctx));
    trailing_no_eq_ctx
        .get_mut_response()
        .add_header(SET_COOKIE, "__Host-invalid=abc; Path=/sub");
    assert_eq!(engine.sign_response(&mut trailing_no_eq_ctx), 0);
    let mut mixed_reject_ctx: Context =
        make_ctx("/app", Some(&format!("tok={active_tok}; bad=unsigned")));
    let reject_unwrap_eng: SignedCookiesEngine = SignedCookiesEngine::new(
        SignedCookiesConfig::with_active_key("k2", b"active-key-material-000000000002")
            .with_tamper_policy(TamperPolicy::Reject400)
            .with_unwrap_verified_cookies(true),
    )
    .unwrap();
    assert!(!reject_unwrap_eng.verify_request(&mut mixed_reject_ctx));
    engine.reset_metrics();
    let mut no_cookie_ctx_2: Context = make_ctx("/app", None);
    assert!(engine.verify_request(&mut no_cookie_ctx_2));
    let mut skipped_path_ctx_2: Context = make_ctx("/healthz", Some("sid=bad"));
    assert!(engine.verify_request(&mut skipped_path_ctx_2));
    let mut skipped_prefix_ctx_2: Context = make_ctx("/public/logo.png", Some("sid=bad"));
    assert!(engine.verify_request(&mut skipped_prefix_ctx_2));
    let cookie_header: String = format!(
        "theme=dark; sid={old_sid}; __Host-pref={old_pref}; tok={active_tok}; exp_c={expired_tok}; evil=unsigned; noeq; =empty"
    );
    let mut ctx: Context = make_ctx("/app", Some(&cookie_header));
    assert!(engine.verify_request(&mut ctx));
    let report: SignedCookiesReport = SignedCookiesPlugin::get_report(&ctx).unwrap();
    assert_eq!(report.verified_value("sid"), Some("u1"));
    assert_eq!(report.verified_value("tok"), Some("t1"));
    assert_eq!(report.verified_value("evil"), None);
    assert!(report.get_has_rotation_needed());
    assert_eq!(report.get_rejected().len(), 2);
    assert_eq!(
        ctx.get_request()
            .try_get_header_front(HEADER_SIGNED_COOKIES_VERIFIED),
        Some("sid,__Host-pref,tok".to_owned())
    );
    assert_eq!(
        ctx.get_request()
            .try_get_header_front(HEADER_SIGNED_COOKIES_ROTATED),
        Some("sid,__Host-pref".to_owned())
    );
    let forwarded_cookie: String = ctx.get_request().try_get_header_front(COOKIE).unwrap();
    assert!(forwarded_cookie.contains("theme=dark"));
    assert!(forwarded_cookie.contains("sid=u1"));
    assert!(!forwarded_cookie.contains("evil="));
    assert!(!forwarded_cookie.contains("exp_c="));
    ctx.get_mut_response()
        .add_header(SET_COOKIE, "sid=fresh_u1; Path=/")
        .add_header(SET_COOKIE, "theme=light; Path=/")
        .add_header(SET_COOKIE, "malformed_sc");
    let changed: usize = engine.sign_response(&mut ctx);
    assert_eq!(changed, 2);
    let out_cookies: VecDeque<String> = ctx.get_response().try_get_header(SET_COOKIE).unwrap();
    assert_eq!(out_cookies.len(), 4);
    assert!(
        out_cookies
            .iter()
            .any(|c: &String| c.starts_with("sid=v1.k2."))
    );
    assert!(
        out_cookies
            .iter()
            .any(|c: &String| c.starts_with("__Host-pref=v1.k2.") && c.contains("Secure"))
    );
    assert!(
        out_cookies
            .iter()
            .any(|c: &String| c == "theme=light; Path=/")
    );
    let mut only_bad_ctx: Context = make_ctx("/app", Some("bad=unsigned"));
    assert!(engine.verify_request(&mut only_bad_ctx));
    assert!(
        only_bad_ctx
            .get_request()
            .try_get_header_front(COOKIE)
            .is_none()
    );
    let snap: SignedCookiesMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_verified(), 3);
    assert_eq!(snap.get_signed(), 1);
    assert_eq!(snap.get_rotated(), 1);
    assert_eq!(snap.get_tampered(), 2);
    assert_eq!(snap.get_expired(), 1);
    assert_eq!(snap.get_skipped(), 3);
    engine.reset_metrics();
    assert_eq!(engine.metrics(), SignedCookiesMetricsSnapshot::default());
    let monitor_eng: SignedCookiesEngine = SignedCookiesEngine::new(
        SignedCookiesConfig::with_active_key("k2", b"active-key-material-000000000002")
            .with_mode(SignedCookiesMode::Monitor)
            .with_tamper_policy(TamperPolicy::Reject400)
            .with_unwrap_verified_cookies(false)
            .with_auto_rotate_on_response(false)
            .with_rotation_cookie_attributes(""),
    )
    .unwrap();
    let mut mon_ctx: Context = make_ctx("/app", Some(&format!("tok={active_tok}; bad=unsigned")));
    assert!(monitor_eng.verify_request(&mut mon_ctx));
    mon_ctx
        .get_mut_response()
        .add_header(SET_COOKIE, "a=b; Path=/");
    assert_eq!(monitor_eng.sign_response(&mut mon_ctx), 0);
    let empty_attr_rot: SignedCookiesEngine = SignedCookiesEngine::new(
        SignedCookiesConfig::with_active_key("k2", b"active-key-material-000000000002")
            .with_verification_key(SigningKeyConfig::from_secret(
                "k1",
                b"retired-key-material-00000000001",
            ))
            .with_tamper_policy(TamperPolicy::Monitor)
            .with_rotation_cookie_attributes(""),
    )
    .unwrap();
    let mut rot_ctx: Context = make_ctx("/app", Some(&format!("sid={old_sid}; bad=x")));
    assert!(empty_attr_rot.verify_request(&mut rot_ctx));
    assert_eq!(empty_attr_rot.sign_response(&mut rot_ctx), 1);
    let reject_eng: SignedCookiesEngine = SignedCookiesEngine::new(
        SignedCookiesConfig::with_active_key("k2", b"active-key-material-000000000002")
            .with_tamper_policy(TamperPolicy::Reject400),
    )
    .unwrap();
    let mut rej_ctx: Context = make_ctx("/app", Some("bad=unsigned"));
    assert!(!reject_eng.verify_request(&mut rej_ctx));
}

#[test]
fn test_plugin_lifecycle_and_end_to_end_server_hooks() {
    let rt: Runtime = Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let client_uninit: TcpStream = TcpStream::connect(addr).await.unwrap();
        let (server_uninit, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
        let mut stream_uninit: Stream = Stream::new(server_uninit, RequestConfig::default(), false);
        let mut ctx_uninit: Context = make_ctx("/uninit", Some("a=b"));
        assert!(!SignedCookiesPlugin::is_initialized());
        assert!(SignedCookiesPlugin::engine().is_none());
        assert!(SignedCookiesPlugin::metrics().is_none());
        assert_eq!(
            SignedCookiesRequestHook::try_handle_sync(&mut stream_uninit, &mut ctx_uninit),
            Some(Status::Continue)
        );
        let req_hook_u: SignedCookiesRequestHook =
            SignedCookiesRequestHook::new(&mut stream_uninit, &mut ctx_uninit).await;
        assert_eq!(
            req_hook_u.handle(&mut stream_uninit, &mut ctx_uninit).await,
            Status::Continue
        );
        assert_eq!(
            SignedCookiesResponseHook::try_handle_sync(&mut stream_uninit, &mut ctx_uninit),
            Some(Status::Continue)
        );
        let resp_hook_u: SignedCookiesResponseHook =
            SignedCookiesResponseHook::new(&mut stream_uninit, &mut ctx_uninit).await;
        assert_eq!(
            resp_hook_u
                .handle(&mut stream_uninit, &mut ctx_uninit)
                .await,
            Status::Continue
        );
        drop(client_uninit);
        let cfg: SignedCookiesConfig =
            SignedCookiesConfig::with_active_key("k2", b"global-active-secret-00000000002")
                .with_verification_key(SigningKeyConfig::from_secret(
                    "k1",
                    b"global-retired-secret-0000000001",
                ))
                .with_tamper_policy(TamperPolicy::Reject400);
        let engine: SignedCookiesEngine = SignedCookiesPlugin::init(cfg.clone()).unwrap();
        assert!(SignedCookiesPlugin::is_initialized());
        assert!(SignedCookiesPlugin::engine().is_some());
        assert!(SignedCookiesPlugin::metrics().is_some());
        assert_eq!(
            SignedCookiesPlugin::init(cfg).err(),
            Some(SignedCookiesError::AlreadyInitialized)
        );
        let client_ok: TcpStream = TcpStream::connect(addr).await.unwrap();
        let (server_ok, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
        let mut stream_ok: Stream = Stream::new(server_ok, RequestConfig::default(), false);
        let signed_cookie: String = engine.sign_cookie_value("sid", "alice").unwrap();
        let mut ctx_ok: Context = make_ctx("/profile", Some(&format!("sid={signed_cookie}")));
        assert_eq!(
            SignedCookiesRequestHook::try_handle_sync(&mut stream_ok, &mut ctx_ok),
            Some(Status::Continue)
        );
        assert_eq!(
            ctx_ok.get_request().try_get_header_front(COOKIE),
            Some("sid=alice".to_owned())
        );
        ctx_ok
            .get_mut_response()
            .add_header(SET_COOKIE, "prefs=compact; Path=/");
        assert_eq!(
            SignedCookiesResponseHook::try_handle_sync(&mut stream_ok, &mut ctx_ok),
            Some(Status::Continue)
        );
        let resp_hook_init: SignedCookiesResponseHook =
            SignedCookiesResponseHook::new(&mut stream_ok, &mut ctx_ok).await;
        assert_eq!(
            resp_hook_init.handle(&mut stream_ok, &mut ctx_ok).await,
            Status::Continue
        );
        drop(client_ok);
        let mut client_bad: TcpStream = TcpStream::connect(addr).await.unwrap();
        let (server_bad, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
        let mut stream_bad: Stream = Stream::new(server_bad, RequestConfig::default(), false);
        let mut ctx_bad: Context = make_ctx("/profile", Some("sid=tampered_value"));
        assert_eq!(
            SignedCookiesRequestHook::try_handle_sync(&mut stream_bad, &mut ctx_bad),
            None
        );
        let req_hook_bad: SignedCookiesRequestHook =
            SignedCookiesRequestHook::new(&mut stream_bad, &mut ctx_bad).await;
        assert_eq!(
            req_hook_bad.handle(&mut stream_bad, &mut ctx_bad).await,
            Status::Reject
        );
        let mut wire_buf: [u8; 512] = [0u8; 512];
        let n: usize = client_bad.read(&mut wire_buf).await.unwrap();
        let wire_text: &str = from_utf8(&wire_buf[..n]).unwrap();
        assert_eq!(BODY_400_JSON.len(), 68);
        assert!(wire_text.starts_with("HTTP/1.1 400 Bad Request\r\n"));
        assert!(wire_text.contains("content-length: 68\r\n"));
        assert!(wire_text.contains("invalid_cookie"));
        let eng_val: SignedCookiesEngine = SignedCookiesEngine::new(
            SignedCookiesConfig::with_active_key("k1", b"0123456789abcdef".to_vec()),
        )
        .unwrap();
        assert_eq!(
            eng_val.sign_cookie_value("sid", "0123456789abcdef;bad"),
            Err(SignedCookiesError::InvalidCookieValue)
        );
        assert_eq!(
            eng_val.sign_cookie_value("sid", "0123456789abcdef bad"),
            Err(SignedCookiesError::InvalidCookieValue)
        );
        let long_val: String = "v".repeat(160);
        let signed_long: String = eng_val
            .sign_cookie_value_at("sid", &long_val, 1_700_000_000)
            .unwrap();
        let verified_long: VerifiedCookie = eng_val
            .verify_cookie_value_at("sid", &signed_long, 1_700_000_000)
            .unwrap();
        assert_eq!(verified_long.get_value(), &long_val);
        let no_mutate_eng: SignedCookiesEngine = SignedCookiesEngine::new(
            SignedCookiesConfig::with_active_key("k1", b"0123456789abcdef".to_vec())
                .with_mode(SignedCookiesMode::Monitor)
                .with_scope(CookieScope::AllowList(vec!["sid".to_owned()])),
        )
        .unwrap();
        let mut ctx_nomut: Context = make_ctx("/p", Some("other=1; sid=bad"));
        assert!(no_mutate_eng.verify_request(&mut ctx_nomut));
        let strip_no_unwrap_eng: SignedCookiesEngine = SignedCookiesEngine::new(
            SignedCookiesConfig::with_active_key("k1", b"0123456789abcdef".to_vec())
                .with_mode(SignedCookiesMode::Enforce)
                .with_tamper_policy(TamperPolicy::StripTampered)
                .with_unwrap_verified_cookies(false),
        )
        .unwrap();
        let valid_cookie: String = strip_no_unwrap_eng
            .sign_cookie_value_at("sid", "ok", 1_700_000_000)
            .unwrap();
        let mut ctx_strip: Context =
            make_ctx("/p", Some(&format!("sid={valid_cookie}; bad=tampered")));
        assert!(strip_no_unwrap_eng.verify_request(&mut ctx_strip));
        let unwrap_mon_eng: SignedCookiesEngine = SignedCookiesEngine::new(
            SignedCookiesConfig::with_active_key("k1", b"0123456789abcdef".to_vec())
                .with_mode(SignedCookiesMode::Enforce)
                .with_tamper_policy(TamperPolicy::Monitor)
                .with_unwrap_verified_cookies(true),
        )
        .unwrap();
        let mut ctx_um: Context =
            make_ctx("/p", Some(&format!("sid={valid_cookie}; bad=tampered")));
        assert!(unwrap_mon_eng.verify_request(&mut ctx_um));
    });
}

#[test]
fn signed_cookies_wave14_simd_prefix_large_maps_and_slot_reuse_coverage() {
    assert!(constant_time_eq(b"12345678a", b"12345678a"));
    assert!(!constant_time_eq(b"12345679a", b"12345678a"));
    assert!(!constant_time_eq(b"12345678a", b"12345678b"));
    assert!(!is_valid_cookie_name("0123456789abcde=0123456789"));

    let sec_ok: Cow<'_, str> = harden_prefix_attrs("__Secure-sid", "; Secure");
    assert!(matches!(sec_ok, Cow::Borrowed(_)));
    let host_ok: Cow<'_, str> = harden_prefix_attrs("__Host-sid", "; Secure; Path=/");
    assert!(matches!(host_ok, Cow::Borrowed(_)));
    let host_bad_path: Cow<'_, str> = harden_prefix_attrs("__Host-sid", "; Path=/sub; Secure");
    assert!(host_bad_path.contains("Path=/"));
    assert!(!host_bad_path.contains("/sub"));
    let host_bad_domain: Cow<'_, str> =
        harden_prefix_attrs("__Host-sid", "; Domain=example.com; Path=/; Secure");
    assert!(!host_bad_domain.contains("Domain"));
    let sec_add: Cow<'_, str> = harden_prefix_attrs("__Secure-sid", "; Path=/app");
    assert!(sec_add.contains("Secure"));
    let host_missing_path: Cow<'_, str> = harden_prefix_attrs("__Host-sid", "; Secure");
    assert!(host_missing_path.contains("Path=/"));

    let empty_hdrs: RequestHeaders = RequestHeaders::default();
    assert!(find_request_header_values(&empty_hdrs, COOKIE).is_none());
    let mut small_req_hdrs: RequestHeaders = RequestHeaders::default();
    let mut other_sq: VecDeque<String> = VecDeque::new();
    other_sq.push_back("v".to_owned());
    small_req_hdrs.insert("x-other".to_owned(), other_sq);
    assert!(find_request_header_values(&small_req_hdrs, COOKIE).is_none());
    let mut big_req_hdrs: RequestHeaders = RequestHeaders::default();
    for i in 0..24usize {
        let mut q: VecDeque<String> = VecDeque::new();
        q.push_back(format!("v{i}"));
        big_req_hdrs.insert(format!("x-pad-{i}"), q);
    }
    let mut ck_q: VecDeque<String> = VecDeque::new();
    ck_q.push_back("a=1".to_owned());
    big_req_hdrs.insert(COOKIE.to_owned(), ck_q);
    assert!(find_request_header_values(&big_req_hdrs, COOKIE).is_some());
    assert!(find_request_header_values(&big_req_hdrs, "x-missing").is_none());

    let mut ctx_small: Context = make_ctx("/p", None);
    ctx_small
        .get_mut_attributes()
        .insert("other".to_owned(), Arc::new(1usize));
    assert!(find_report_ref(&ctx_small).is_none());
    ctx_small
        .get_mut_attributes()
        .insert(ATTR_REPORT_MAP_KEY.to_owned(), Arc::new(42usize));
    store_report_reusing_slot(&mut ctx_small, SignedCookiesReport::default());
    store_report_reusing_slot(&mut ctx_small, SignedCookiesReport::default());
    let shared_small: ArcAnySendSync = ctx_small
        .get_attributes()
        .get(ATTR_REPORT_MAP_KEY)
        .cloned()
        .unwrap();
    store_report_reusing_slot(&mut ctx_small, SignedCookiesReport::default());
    drop(shared_small);

    let mut ctx_big: Context = make_ctx("/p", None);
    for i in 0..24usize {
        ctx_big
            .get_mut_attributes()
            .insert(format!("pad-{i}"), Arc::new(i));
    }
    assert!(find_report_ref(&ctx_big).is_none());
    store_report_reusing_slot(&mut ctx_big, SignedCookiesReport::default());
    assert!(find_report_ref(&ctx_big).is_some());
    store_report_reusing_slot(&mut ctx_big, SignedCookiesReport::default());

    let root_eng: SignedCookiesEngine = SignedCookiesEngine::new(
        SignedCookiesConfig::with_active_key("k1", b"0123456789abcdef".to_vec())
            .with_exclude_prefix("/"),
    )
    .unwrap();
    assert!(root_eng.is_path_excluded("/anything"));

    let multi_eng: SignedCookiesEngine = SignedCookiesEngine::new(
        SignedCookiesConfig::with_active_key("k1", b"0123456789abcdef".to_vec())
            .with_exclude_prefix("/pub")
            .with_exclude_prefix("/health/live"),
    )
    .unwrap();
    assert!(!multi_eng.is_path_excluded("/"));
    assert!(!multi_eng.is_path_excluded("/zzz/page"));
    assert!(!multi_eng.is_path_excluded("/p/miss"));
    assert!(multi_eng.is_path_excluded("/pub/ok"));

    let mut ctx_empty_sc: Context = make_ctx("/api", None);
    ctx_empty_sc
        .get_mut_response()
        .get_mut_headers()
        .insert(SET_COOKIE.to_owned(), VecDeque::new());
    assert_eq!(multi_eng.sign_response(&mut ctx_empty_sc), 0);

    let mut ctx_big_none: Context = make_ctx("/api", None);
    for i in 0..24usize {
        let mut q: VecDeque<String> = VecDeque::new();
        q.push_back(format!("v{i}"));
        ctx_big_none
            .get_mut_response()
            .get_mut_headers()
            .insert(format!("x-r-{i}"), q);
    }
    ctx_big_none
        .get_mut_response()
        .get_mut_headers()
        .insert("x-empty".to_owned(), VecDeque::new());
    assert_eq!(multi_eng.sign_response(&mut ctx_big_none), 0);

    let mut ctx_big_lower: Context = make_ctx("/api", None);
    for i in 0..24usize {
        let mut q: VecDeque<String> = VecDeque::new();
        q.push_back(format!("v{i}"));
        ctx_big_lower
            .get_mut_response()
            .get_mut_headers()
            .insert(format!("x-r-{i}"), q);
    }
    let mut sc_q: VecDeque<String> = VecDeque::new();
    sc_q.push_back("sid=hello; Path=/".to_owned());
    ctx_big_lower
        .get_mut_response()
        .get_mut_headers()
        .insert(SET_COOKIE.to_owned(), sc_q);
    assert_eq!(multi_eng.sign_response(&mut ctx_big_lower), 1);

    let mut ctx_big_mixed: Context = make_ctx("/api", None);
    for i in 0..24usize {
        let mut q: VecDeque<String> = VecDeque::new();
        q.push_back(format!("v{i}"));
        ctx_big_mixed
            .get_mut_response()
            .get_mut_headers()
            .insert(format!("x-r-{i}"), q);
    }
    ctx_big_mixed
        .get_mut_response()
        .get_mut_headers()
        .insert(SET_COOKIE.to_owned(), VecDeque::new());
    let mut sc_mixed: VecDeque<String> = VecDeque::new();
    sc_mixed.push_back("sid=mixed; Path=/".to_owned());
    ctx_big_mixed
        .get_mut_response()
        .get_mut_headers()
        .insert("Set-Cookie".to_owned(), sc_mixed);
    assert_eq!(multi_eng.sign_response(&mut ctx_big_mixed), 1);

    assert_eq!(length_mask_bit(100), 1u64);
    let sec_a: &str = "super-secret-signing-key-32bytes!";
    let mut empty_req_h: RequestHeaders = RequestHeaders::default();
    set_request_header_in_place(&mut empty_req_h, "cookie", "a=1".to_owned());
    empty_req_h.insert("x-empty".to_owned(), VecDeque::new());
    set_request_header_in_place(&mut empty_req_h, "x-empty", "v".to_owned());
    for i in 0..24 {
        empty_req_h.insert(format!("x-p-{i}"), VecDeque::from(["1".to_owned()]));
    }
    set_request_header_in_place(&mut empty_req_h, "cookie", "a=2".to_owned());

    let no_ex_eng: SignedCookiesEngine =
        SignedCookiesEngine::new(SignedCookiesConfig::with_active_key("k1", sec_a)).unwrap();
    assert!(!no_ex_eng.is_path_excluded("/any"));
    assert!(no_ex_eng.sign_cookie_value("sid", "bad\x01val").is_err());

    let mut big_ex_cfg: SignedCookiesConfig = SignedCookiesConfig::with_active_key("k1", sec_a)
        .with_exclude_path("/")
        .with_scope(CookieScope::AllowList(
            (0..12).map(|i: usize| format!("c{i}")).collect(),
        ));
    for i in 0..12 {
        big_ex_cfg = big_ex_cfg.with_exclude_path(format!("/ex{i}"));
    }
    let big_ex_eng: SignedCookiesEngine = SignedCookiesEngine::new(big_ex_cfg).unwrap();
    assert!(big_ex_eng.is_path_excluded("/"));
    assert!(big_ex_eng.is_path_excluded("/ex3"));
    assert!(!big_ex_eng.is_path_excluded("/exZ"));
    assert!(!big_ex_eng.is_path_excluded("/zzz"));
    assert!(big_ex_eng.is_cookie_governed("c3"));
    assert!(!big_ex_eng.is_cookie_governed("cZ"));
    assert!(!big_ex_eng.is_cookie_governed(""));
    assert!(!big_ex_eng.is_cookie_governed("zzzzz"));
    assert!(!big_ex_eng.is_cookie_governed("z1"));

    let deny_big_eng: SignedCookiesEngine = SignedCookiesEngine::new(
        SignedCookiesConfig::with_active_key("k1", sec_a)
            .with_exclude_path("/health")
            .with_scope(CookieScope::DenyList(
                (0..12).map(|i: usize| format!("d{i}")).collect(),
            )),
    )
    .unwrap();
    assert!(!deny_big_eng.is_path_excluded("/healtx"));
    assert!(!deny_big_eng.is_cookie_governed("d3"));
    assert!(deny_big_eng.is_cookie_governed("dZ"));
    assert!(deny_big_eng.is_cookie_governed(""));
    assert!(deny_big_eng.is_cookie_governed("zzzzzz"));

    let pref_eng: SignedCookiesEngine = SignedCookiesEngine::new(
        SignedCookiesConfig::with_active_key("k1", sec_a).with_scope(CookieScope::Prefixes(vec![
            "app_".to_owned(),
            "s_".to_owned(),
        ])),
    )
    .unwrap();
    assert!(pref_eng.is_cookie_governed("app_1"));
    assert!(!pref_eng.is_cookie_governed("zzz_1"));

    let pref_empty_eng: SignedCookiesEngine = SignedCookiesEngine::new(
        SignedCookiesConfig::with_active_key("k1", sec_a)
            .with_scope(CookieScope::Prefixes(vec!["".to_owned()])),
    )
    .unwrap();
    assert!(pref_empty_eng.is_cookie_governed("any"));

    let mon_eng: SignedCookiesEngine = SignedCookiesEngine::new(
        SignedCookiesConfig::with_active_key("k1", sec_a)
            .with_mode(SignedCookiesMode::Monitor)
            .with_scope(CookieScope::AllowList(vec!["sid".to_owned()])),
    )
    .unwrap();
    let mut ctx_mon_sc: Context = make_ctx("/api", None);
    let mut sc_mon: VecDeque<String> = VecDeque::new();
    sc_mon.push_back("noequals".to_owned());
    sc_mon.push_back("other=1; Path=/".to_owned());
    sc_mon.push_back("sid=ok; Path=/".to_owned());
    sc_mon.push_back("sid=bad\x01; Path=/".to_owned());
    ctx_mon_sc
        .get_mut_response()
        .get_mut_headers()
        .insert(SET_COOKIE.to_owned(), sc_mon);
    assert_eq!(mon_eng.sign_response(&mut ctx_mon_sc), 0);

    let enf_allow_eng: SignedCookiesEngine = SignedCookiesEngine::new(
        SignedCookiesConfig::with_active_key("k1", sec_a)
            .with_mode(SignedCookiesMode::Enforce)
            .with_scope(CookieScope::AllowList(vec!["sid".to_owned()])),
    )
    .unwrap();
    let mut ctx_enf_sc: Context = make_ctx("/api", None);
    let mut sc_enf: VecDeque<String> = VecDeque::new();
    sc_enf.push_back("noequals".to_owned());
    sc_enf.push_back("other=1; Path=/".to_owned());
    sc_enf.push_back("sid=bad\x01; Path=/".to_owned());
    ctx_enf_sc
        .get_mut_response()
        .get_mut_headers()
        .insert(SET_COOKIE.to_owned(), sc_enf);
    assert_eq!(enf_allow_eng.sign_response(&mut ctx_enf_sc), 0);

    let mut big_noroot_cfg: SignedCookiesConfig = SignedCookiesConfig::with_active_key("k1", sec_a)
        .with_scope(CookieScope::AllowList(vec![
            "".to_owned(),
            "sid".to_owned(),
        ]));
    for i in 0..10 {
        big_noroot_cfg = big_noroot_cfg.with_exclude_path(format!("/nx{i}"));
    }
    let _: SignedCookiesEngine = SignedCookiesEngine::new(big_noroot_cfg).unwrap();

    let pref_len_eng: SignedCookiesEngine = SignedCookiesEngine::new(
        SignedCookiesConfig::with_active_key("k1", sec_a)
            .with_exclude_prefix("/")
            .with_scope(CookieScope::Prefixes(vec![
                "a_".to_owned(),
                "longer_".to_owned(),
            ])),
    )
    .unwrap();
    assert!(pref_len_eng.is_path_excluded("/"));

    let mut ctx_mon_mixed: Context = make_ctx("/api", None);
    ctx_mon_mixed.get_mut_response().get_mut_headers().insert(
        "Set-Cookie".to_owned(),
        VecDeque::from(["sid=ok; Path=/".to_owned()]),
    );
    assert_eq!(mon_eng.sign_response(&mut ctx_mon_mixed), 0);

    let mut ctx_enf_mixed_bad: Context = make_ctx("/api", None);
    ctx_enf_mixed_bad
        .get_mut_response()
        .get_mut_headers()
        .insert(
            "Set-Cookie".to_owned(),
            VecDeque::from([
                "sid=bad\x01; Path=/".to_owned(),
                "other=1; Path=/".to_owned(),
            ]),
        );
    assert_eq!(enf_allow_eng.sign_response(&mut ctx_enf_mixed_bad), 0);
}
