use super::*;

fn key_primary() -> Vec<u8> {
    b"0123456789abcdef0123456789abcdef".to_vec()
}

fn key_secondary() -> Vec<u8> {
    b"fedcba9876543210fedcba9876543210".to_vec()
}

fn hex_of(bytes: &[u8]) -> String {
    let mut out: String = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let hi: u8 = b >> 4;
        let lo: u8 = b & 0x0F;
        let hex: &[u8; 16] = b"0123456789abcdef";
        out.push(hex[usize::from(hi)] as char);
        out.push(hex[usize::from(lo)] as char);
    }
    out
}

fn set_req_hdr(req: &mut Request, k: &str, v: &str) {
    let mut dq: VecDeque<String> = VecDeque::new();
    dq.push_back(v.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(k.to_owned(), dq);
}

fn add_req_hdr(req: &mut Request, k: &str, v: &str) {
    req.get_mut_headers()
        .entry(k.to_owned())
        .or_default()
        .push_back(v.to_owned());
}

fn extract_set_cookie_value(resp: &Response, cookie_name: &str) -> Option<String> {
    let vals: &VecDeque<String> = resp.get_headers().get(SET_COOKIE)?;
    let prefix: String = format!("{cookie_name}=");
    for val in vals {
        if let Some(rest) = val.strip_prefix(&prefix) {
            let end: usize = rest.find(';').unwrap_or(rest.len());
            return Some(rest[..end].to_owned());
        }
    }
    None
}

async fn make_test_stream() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        hyperlane::tokio::join!(TcpStream::connect(addr), listener.accept());
    let client: TcpStream = client_res.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    (
        Stream::new(server_tcp, RequestConfig::default(), false),
        client,
    )
}

#[test]
fn test_crypto_rfc4231_sha256_b64url_and_primitives() {
    let abc: Sha256Digest = sha256(b"abc");
    assert_eq!(
        hex_of(&abc),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let block56: [u8; 56] = [b'a'; 56];
    let d56: Sha256Digest = sha256(&block56);
    assert_eq!(
        hex_of(&d56),
        "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"
    );
    let block70: [u8; 70] = [b'z'; 70];
    let d70: Sha256Digest = sha256(&block70);
    assert_ne!(d70, [0u8; 32]);

    let key1: [u8; 20] = [0x0b; 20];
    let mid1: HmacSha256Midstate = build_hmac_midstate(&key1);
    let mac1: Sha256Digest = hmac_sha256_with_midstate(&mid1, b"Hi There");
    assert_eq!(
        hex_of(&mac1),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );

    let mid2: HmacSha256Midstate = build_hmac_midstate(b"Jefe");
    let mac2: Sha256Digest = hmac_sha256_with_midstate(&mid2, b"what do ya want for nothing?");
    assert_eq!(
        hex_of(&mac2),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );

    let key6: [u8; 131] = [0xaa; 131];
    let mid6: HmacSha256Midstate = build_hmac_midstate(&key6);
    let mac6: Sha256Digest = hmac_sha256_with_midstate(
        &mid6,
        b"Test Using Larger Than Block-Size Key - Hash Key First",
    );
    assert_eq!(
        hex_of(&mac6),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );

    assert!(constant_time_eq_32(&mac1, &mac1));
    assert!(!constant_time_eq_32(&mac1, &mac2));
    let mut flipped: Sha256Digest = mac1;
    flipped[31] ^= 1;
    assert!(!constant_time_eq_32(&mac1, &flipped));

    let enc: HmacB64UrlBuf = encode_b64url_32(&mac1);
    assert_eq!(decode_b64url_32(&enc), Some(mac1));
    assert_eq!(decode_b64url_32(&enc[..42]), None);
    let mut bad_char: HmacB64UrlBuf = enc;
    bad_char[5] = b'+';
    assert_eq!(decode_b64url_32(&bad_char), None);
    let mut bad_tail: HmacB64UrlBuf = enc;
    bad_tail[42] = b'B';
    assert_eq!(decode_b64url_32(&bad_tail), None);

    assert_eq!(system_time_to_secs(UNIX_EPOCH - Duration::from_secs(1)), 0);
    assert!(system_time_to_secs(UNIX_EPOCH + Duration::from_secs(42)) == 42);

    let mut d: [MaybeUninit<u8>; 20] = [const { MaybeUninit::uninit() }; 20];
    assert_eq!(format_u64_uninit(7, &mut d), b"7");
    assert_eq!(format_u64_uninit(42, &mut d), b"42");
    assert_eq!(format_u64_uninit(3600, &mut d), b"3600");
    assert_eq!(format_u64_uninit(5_000_000_000, &mut d), b"5000000000");

    assert_eq!(parse_u64_strict(b""), None);
    assert_eq!(parse_u64_strict(b"123456789012345678901"), None);
    assert_eq!(parse_u64_strict(b"12a4"), None);
    assert_eq!(parse_u64_strict(b"18446744073709551615"), Some(u64::MAX));
    assert_eq!(parse_u64_strict(b"18446744073709551616"), None);
    assert_eq!(parse_u64_strict(b"99999999999999999999"), None);
    assert_eq!(parse_u64_strict(b"1844674407370955161x"), None);

    assert_eq!(find_byte_simd(b"a=1;b=2", b';'), Some(3));
    assert_eq!(find_byte_simd(b"short_no_semi", b';'), None);
    assert_eq!(find_byte_simd(b"0123456789abcdef;tail", b';'), Some(16));
    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789abcdef", b';'),
        None
    );
    assert_eq!(
        find_byte_simd(b"0123456789abcdef01234567;89abcdef", b';'),
        Some(24)
    );

    assert_eq!(
        extract_cookie_value("foo=bar; \thl_sticky=val123\t ; other=1", b"hl_sticky"),
        Some("val123")
    );
    assert_eq!(
        extract_cookie_value(
            "very_long_cookie_name=0123456789abcdef; hl_sticky=ok",
            b"hl_sticky"
        ),
        Some("ok")
    );
    assert_eq!(extract_cookie_value("a=1; b=2", b"hl_sticky"), None);
    assert_eq!(trim_ows(b" \t abc \t "), b"abc");

    assert_ne!(hash_ip_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))), 0);
    assert_ne!(
        hash_ip_addr(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))),
        0
    );
    assert_ne!(wyhash64(b"short"), wyhash64(b"0123456789abcdef"));
    assert_ne!(wyhash64(b""), wyhash64(b"12345678"));
}

#[test]
fn test_config_presets_validation_errors_and_debug() {
    let presets: [StickySessionPreset; 5] = [
        StickySessionPreset::StandardWeb,
        StickySessionPreset::StrictSecureApi,
        StickySessionPreset::WeightedCanaryPool,
        StickySessionPreset::KeyRotationReady,
        StickySessionPreset::MonitorAudit,
    ];
    for p in presets {
        let cfg: StickySessionConfig = StickySessionConfig::from_preset(p)
            .with_backends([StickyBackend::new("node-1").with_weight(1)])
            .with_primary_key(key_primary())
            .with_secondary_key(Some(key_secondary()));
        let engine: StickySessionEngine = StickySessionEngine::compile(cfg).unwrap();
        let dbg_str: String = format!("{engine:?}");
        assert!(dbg_str.contains("StickySessionEngine"));
    }

    fn base() -> StickySessionConfig {
        StickySessionConfig::standard_web()
            .with_backends([StickyBackend::new("node-a")])
            .with_primary_key(key_primary())
    }

    let err_cases: [(StickySessionConfig, StickySessionError); 19] = [
        (
            base().with_backends(Vec::new()),
            StickySessionError::EmptyBackends,
        ),
        (
            base().with_backends(
                (0..=MAX_BACKENDS).map(|i: usize| StickyBackend::new(format!("b{i}"))),
            ),
            StickySessionError::TooManyBackends,
        ),
        (
            base().with_primary_key(b"short".to_vec()),
            StickySessionError::WeakSigningKey,
        ),
        (
            base().with_secondary_key(Some(b"short".to_vec())),
            StickySessionError::WeakSigningKey,
        ),
        (base().with_ttl_secs(0), StickySessionError::InvalidTtl),
        (
            base().with_ttl_secs(60).with_renew_window_secs(60),
            StickySessionError::InvalidTtl,
        ),
        (
            base().with_cookie_name("bad name"),
            StickySessionError::InvalidCookieName("bad name".to_owned()),
        ),
        (
            base().with_cookie_name(""),
            StickySessionError::InvalidCookieName(String::new()),
        ),
        (
            base().with_cookie_path("no-slash"),
            StickySessionError::InvalidPath("no-slash".to_owned()),
        ),
        (
            base().with_cookie_domain(Some("bad;domain")),
            StickySessionError::InvalidPath("bad;domain".to_owned()),
        ),
        (
            base().with_cookie_domain(Some("")),
            StickySessionError::InvalidPath(String::new()),
        ),
        (
            base()
                .with_cookie_name("__Host-bad")
                .with_cookie_domain(Some("example.com")),
            StickySessionError::CookieHardeningViolation,
        ),
        (
            base().with_cookie_name("__Secure-bad").with_secure(false),
            StickySessionError::CookieHardeningViolation,
        ),
        (
            base()
                .with_same_site(StickySameSite::None)
                .with_secure(false),
            StickySessionError::CookieHardeningViolation,
        ),
        (
            base().with_upstream_header("bad header"),
            StickySessionError::InvalidHeaderName("bad header".to_owned()),
        ),
        (
            base().with_diagnostic_header("bad header"),
            StickySessionError::InvalidHeaderName("bad header".to_owned()),
        ),
        (
            base().with_fallback(AffinityFallback::Header("bad header".to_owned())),
            StickySessionError::InvalidHeaderName("bad header".to_owned()),
        ),
        (
            base().with_fallback(AffinityFallback::HeaderOrClientIp("bad header".to_owned())),
            StickySessionError::InvalidHeaderName("bad header".to_owned()),
        ),
        (
            base().with_excluded_paths(["bad-path"]),
            StickySessionError::InvalidPath("bad-path".to_owned()),
        ),
    ];
    for (cfg, expected) in err_cases {
        let actual: StickySessionError = StickySessionEngine::compile(cfg).unwrap_err();
        assert_eq!(actual, expected);
        assert!(!actual.to_string().is_empty());
    }

    assert_eq!(
        StickySessionEngine::compile(base().with_excluded_prefixes(["bad-prefix"])).unwrap_err(),
        StickySessionError::InvalidPath("bad-prefix".to_owned())
    );
    assert_eq!(
        StickySessionEngine::compile(base().with_backends([StickyBackend::new("bad.dot")]))
            .unwrap_err(),
        StickySessionError::InvalidBackendId("bad.dot".to_owned())
    );
    assert_eq!(
        StickySessionEngine::compile(base().with_backends([StickyBackend::new("a".repeat(65))]))
            .unwrap_err(),
        StickySessionError::InvalidBackendId("a".repeat(65))
    );
    assert_eq!(
        StickySessionEngine::compile(
            base().with_backends([StickyBackend::new("dup"), StickyBackend::new("dup")])
        )
        .unwrap_err(),
        StickySessionError::DuplicateBackendId("dup".to_owned())
    );
    assert_eq!(
        StickySessionEngine::compile(
            base().with_backends([StickyBackend::new("w0").with_weight(0)])
        )
        .unwrap_err(),
        StickySessionError::InvalidBackendWeight("w0".to_owned())
    );
    assert_eq!(
        StickySessionEngine::compile(
            base().with_backends([StickyBackend::new("wbig").with_weight(1001)])
        )
        .unwrap_err(),
        StickySessionError::InvalidBackendWeight("wbig".to_owned())
    );
    assert!(
        !StickySessionError::AlreadyInitialized
            .to_string()
            .is_empty()
    );

    let same_site_none_ok: StickySessionEngine = StickySessionEngine::compile(
        base()
            .with_cookie_domain(Some("example.com"))
            .with_http_only(false)
            .with_secure(true)
            .with_same_site(StickySameSite::None),
    )
    .unwrap();
    assert_eq!(same_site_none_ok.sign_cookie_value("bad.id", 100), None);
}

#[test]
fn test_affinity_lifecycle_rotation_renewal_failover_draining_and_exclusions() {
    let cfg: StickySessionConfig = StickySessionConfig::key_rotation_ready()
        .with_backends([
            StickyBackend::new("app-a").with_weight(2),
            StickyBackend::new("app-b").with_weight(1),
            StickyBackend::new("app-c")
                .with_weight(1)
                .with_draining(true),
        ])
        .with_primary_key(key_primary())
        .with_secondary_key(Some(key_secondary()))
        .with_ttl_secs(3600)
        .with_renew_window_secs(600)
        .with_excluded_paths(["/healthz", "/readyz", "/"])
        .with_excluded_prefixes(["/static/", "/metrics"]);
    let engine: StickySessionEngine = StickySessionEngine::compile(cfg).unwrap();

    assert_eq!(engine.backend_status("app-a"), Some((true, false)));
    assert_eq!(engine.backend_status("app-c"), Some((true, true)));
    assert_eq!(engine.backend_status("missing"), None);
    assert!(!engine.set_backend_health("missing", false));
    assert!(!engine.set_backend_draining("missing", true));

    assert!(engine.is_path_excluded("/healthz"));
    assert!(engine.is_path_excluded("/"));
    assert!(engine.is_path_excluded("/static"));
    assert!(engine.is_path_excluded("/static/app.js"));
    assert!(!engine.is_path_excluded("/static-other"));
    assert!(!engine.is_path_excluded("/api/v1/users"));

    let now: u64 = 1_700_000_000;
    let peer: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 44321);

    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path("/healthz".to_owned());
    engine.apply_request_with_peer_at(Some(peer), &mut ctx, now);
    engine.apply_response(&mut ctx);
    let bypassed_sum: StickySessionSummary = StickySessionPlugin::summary(&ctx).unwrap();
    assert_eq!(bypassed_sum.get_action(), StickySessionAction::Bypassed);

    ctx.get_mut_request().set_path("/api/orders".to_owned());
    engine.apply_request_with_peer_at(Some(peer), &mut ctx, now);
    engine.apply_response(&mut ctx);
    let assigned_sum: StickySessionSummary = StickySessionPlugin::summary(&ctx).unwrap();
    assert_eq!(assigned_sum.get_action(), StickySessionAction::Assigned);
    assert!(assigned_sum.get_cookie_issued());
    let assigned_backend: String = assigned_sum.get_backend_id().clone();
    assert_eq!(
        ctx.get_request()
            .get_headers()
            .get("x-upstream-backend")
            .and_then(VecDeque::back)
            .map(String::as_str),
        Some(assigned_backend.as_str())
    );
    let issued_cookie: String =
        extract_set_cookie_value(ctx.get_response(), DEFAULT_COOKIE_NAME).unwrap();

    let mut pinned_ctx: Context = Context::default();
    pinned_ctx
        .get_mut_request()
        .set_path("/api/orders".to_owned());
    set_req_hdr(
        pinned_ctx.get_mut_request(),
        COOKIE,
        &format!("other=1; {DEFAULT_COOKIE_NAME}={issued_cookie}"),
    );
    engine.apply_request_with_peer_at(Some(peer), &mut pinned_ctx, now + 100);
    engine.apply_response(&mut pinned_ctx);
    let pinned_sum: StickySessionSummary = StickySessionPlugin::summary(&pinned_ctx).unwrap();
    assert_eq!(pinned_sum.get_action(), StickySessionAction::Pinned);
    assert_eq!(pinned_sum.get_backend_id(), &assigned_backend);
    assert!(!pinned_sum.get_cookie_issued());

    engine.apply_request_with_peer_at(Some(peer), &mut pinned_ctx, now + 3100);
    engine.apply_response(&mut pinned_ctx);
    let renewed_sum: StickySessionSummary = StickySessionPlugin::summary(&pinned_ctx).unwrap();
    assert_eq!(renewed_sum.get_action(), StickySessionAction::Renewed);
    assert!(renewed_sum.get_cookie_issued());

    engine.apply_request_with_peer_at(Some(peer), &mut pinned_ctx, now + 4000);
    let expired_sum: StickySessionSummary = StickySessionPlugin::summary(&pinned_ctx).unwrap();
    assert_eq!(expired_sum.get_action(), StickySessionAction::Failover);
    assert_eq!(
        expired_sum.get_failover_reason(),
        StickyFailoverReason::ExpiredCookie
    );

    let sec_mid: HmacSha256Midstate = build_hmac_midstate(&key_secondary());
    let sec_cookie: String = format_signed_cookie_value("app-b", now + 2000, &sec_mid);
    let mut rot_ctx: Context = Context::default();
    rot_ctx.get_mut_request().set_path("/api/rot".to_owned());
    set_req_hdr(
        rot_ctx.get_mut_request(),
        COOKIE,
        &format!("{DEFAULT_COOKIE_NAME}={sec_cookie}"),
    );
    engine.apply_request_with_peer_at(None, &mut rot_ctx, now);
    engine.apply_response(&mut rot_ctx);
    let rot_sum: StickySessionSummary = StickySessionPlugin::summary(&rot_ctx).unwrap();
    assert_eq!(rot_sum.get_action(), StickySessionAction::Rotated);
    assert!(rot_sum.get_key_rotated());
    assert_eq!(rot_sum.get_backend_id(), "app-b");

    let removed_cookie: String = engine.sign_cookie_value("old-node", now + 2000).unwrap();
    set_req_hdr(
        rot_ctx.get_mut_request(),
        COOKIE,
        &format!("{DEFAULT_COOKIE_NAME}={removed_cookie}"),
    );
    engine.apply_request_with_peer_at(None, &mut rot_ctx, now);
    let rem_sum: StickySessionSummary = StickySessionPlugin::summary(&rot_ctx).unwrap();
    assert_eq!(rem_sum.get_action(), StickySessionAction::Failover);
    assert_eq!(
        rem_sum.get_failover_reason(),
        StickyFailoverReason::BackendRemoved
    );

    for bad in [
        "nodots",
        ".1234.sig",
        "app-a.",
        "app-a..sig",
        "app-a.1234.short",
        "app-a.notnum.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "app-a.1800000000.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ] {
        set_req_hdr(
            rot_ctx.get_mut_request(),
            COOKIE,
            &format!("{DEFAULT_COOKIE_NAME}={bad}"),
        );
        engine.apply_request_with_peer_at(None, &mut rot_ctx, now);
        let bad_sum: StickySessionSummary = StickySessionPlugin::summary(&rot_ctx).unwrap();
        assert_eq!(bad_sum.get_action(), StickySessionAction::Failover);
        assert_eq!(
            bad_sum.get_failover_reason(),
            StickyFailoverReason::InvalidCookie
        );
    }

    assert!(engine.set_backend_health("app-b", false));
    assert_eq!(engine.backend_status("app-b"), Some((false, false)));
    let valid_b_cookie: String = engine.sign_cookie_value("app-b", now + 2000).unwrap();
    set_req_hdr(
        rot_ctx.get_mut_request(),
        COOKIE,
        &format!("{DEFAULT_COOKIE_NAME}={valid_b_cookie}"),
    );
    engine.apply_request_with_peer_at(None, &mut rot_ctx, now);
    let unhlth_sum: StickySessionSummary = StickySessionPlugin::summary(&rot_ctx).unwrap();
    assert_eq!(unhlth_sum.get_action(), StickySessionAction::Failover);
    assert_eq!(
        unhlth_sum.get_failover_reason(),
        StickyFailoverReason::BackendUnhealthy
    );
    assert_ne!(unhlth_sum.get_backend_id(), "app-b");

    set_req_hdr(
        rot_ctx.get_mut_request(),
        COOKIE,
        &format!("{DEFAULT_COOKIE_NAME}={sec_cookie}"),
    );
    engine.apply_request_with_peer_at(None, &mut rot_ctx, now);
    assert_eq!(
        StickySessionPlugin::summary(&rot_ctx)
            .unwrap()
            .get_failover_reason(),
        StickyFailoverReason::BackendUnhealthy
    );

    assert!(engine.set_backend_health("app-a", false));
    assert!(engine.set_backend_draining("app-c", true));
    let mut drain_fallback_ctx: Context = Context::default();
    drain_fallback_ctx
        .get_mut_request()
        .set_path("/api/x".to_owned());
    engine.apply_request_with_peer_at(None, &mut drain_fallback_ctx, now);
    assert_eq!(
        StickySessionPlugin::summary(&drain_fallback_ctx)
            .unwrap()
            .get_backend_id(),
        "app-c"
    );

    assert!(engine.set_backend_health("app-c", false));
    engine.apply_request_with_peer_at(None, &mut drain_fallback_ctx, now);
    engine.apply_response(&mut drain_fallback_ctx);
    let exh_sum: StickySessionSummary = StickySessionPlugin::summary(&drain_fallback_ctx).unwrap();
    assert_eq!(exh_sum.get_action(), StickySessionAction::NoHealthyBackend);
    assert_eq!(
        exh_sum.get_failover_reason(),
        StickyFailoverReason::PoolExhausted
    );

    assert!(engine.set_backend_health("app-a", true));
    assert!(engine.set_backend_draining("app-c", false));
    let stats: StickySessionStats = engine.stats();
    assert!(stats.get_total_requests() > 10);
    assert!(stats.get_bypassed() >= 1);
    assert!(stats.get_pinned_hits() >= 3);
    assert!(stats.get_renewals() >= 1);
    assert!(stats.get_key_rotations() >= 1);
    assert!(stats.get_invalid_cookies() >= 7);
    assert!(stats.get_expired_cookies() >= 1);
    assert!(stats.get_no_healthy_backend() >= 1);
    assert!(stats.get_cookies_issued() >= 3);
    assert!(stats.get_vary_headers_merged() >= 2);
    engine.reset_stats();
    assert_eq!(engine.stats().get_total_requests(), 0);
}

#[test]
fn test_large_pools_fallbacks_vary_merge_monitor_and_slot_reuse() {
    let many_backends: Vec<StickyBackend> = (0..20)
        .map(|i: usize| StickyBackend::new(format!("node-{i:02}")))
        .collect();
    let many_excluded: Vec<String> = (0..10).map(|i: usize| format!("/exc-{i}")).collect();
    let cfg: StickySessionConfig = StickySessionConfig::strict_secure_api()
        .with_backends(many_backends)
        .with_primary_key(key_primary())
        .with_secondary_key(Some(key_secondary()))
        .with_allow_draining_affinity(false)
        .with_excluded_paths(many_excluded)
        .with_excluded_prefixes(["/"]);
    let engine_root: StickySessionEngine = StickySessionEngine::compile(cfg).unwrap();
    assert!(engine_root.is_path_excluded("/exc-5"));
    assert!(engine_root.is_path_excluded("/anything"));
    assert!(engine_root.backend_status("node-19").is_some());
    assert!(engine_root.set_backend_draining("node-00", true));

    let cfg_hdr: StickySessionConfig = StickySessionConfig::standard_web()
        .with_backends([
            StickyBackend::new("n1"),
            StickyBackend::new("n2").with_draining(true),
        ])
        .with_primary_key(key_primary())
        .with_secondary_key(Some(key_secondary()))
        .with_allow_draining_affinity(false)
        .with_fallback(AffinityFallback::Header("X-Tenant-Id".to_owned()))
        .with_cookie_domain(Some("a".repeat(320)));
    let eng_hdr: StickySessionEngine = StickySessionEngine::compile(cfg_hdr).unwrap();
    let now: u64 = 1_700_000_000;
    let mut req: Request = Request::default();
    req.set_path("/api/t".to_owned());
    for i in 0..20 {
        set_req_hdr(&mut req, &format!("x-extra-{i}"), "val");
    }
    set_req_hdr(&mut req, "x-tenant-id", "tenant-acme");
    let sum1: StickySessionSummary = eng_hdr.evaluate(&req, None);
    assert_eq!(sum1.get_action(), StickySessionAction::Assigned);

    let mut req_no_hdr: Request = Request::default();
    req_no_hdr.set_path("/api/t".to_owned());
    let sum2: StickySessionSummary = eng_hdr.evaluate(&req_no_hdr, None);
    assert_eq!(sum2.get_action(), StickySessionAction::Assigned);

    let drain_prim: String = eng_hdr.sign_cookie_value("n2", now + 1000).unwrap();
    set_req_hdr(
        &mut req,
        COOKIE,
        &format!("{DEFAULT_COOKIE_NAME}={drain_prim}"),
    );
    let mut drain_ctx: Context = Context::default();
    drain_ctx.set_request(req.clone());
    eng_hdr.apply_request_with_peer_at(None, &mut drain_ctx, now);
    eng_hdr.apply_response(&mut drain_ctx);
    assert_eq!(
        StickySessionPlugin::summary(&drain_ctx)
            .unwrap()
            .get_failover_reason(),
        StickyFailoverReason::BackendDraining
    );
    assert!(extract_set_cookie_value(drain_ctx.get_response(), DEFAULT_COOKIE_NAME).is_some());

    let sec_mid: HmacSha256Midstate = build_hmac_midstate(&key_secondary());
    let drain_sec: String = format_signed_cookie_value("n2", now + 1000, &sec_mid);
    set_req_hdr(
        drain_ctx.get_mut_request(),
        COOKIE,
        &format!("{DEFAULT_COOKIE_NAME}={drain_sec}"),
    );
    eng_hdr.apply_request_with_peer_at(None, &mut drain_ctx, now);
    assert_eq!(
        StickySessionPlugin::summary(&drain_ctx)
            .unwrap()
            .get_failover_reason(),
        StickyFailoverReason::BackendDraining
    );

    let cfg_both: StickySessionConfig = StickySessionConfig::strict_secure_api()
        .with_backends([StickyBackend::new("b1"), StickyBackend::new("b2")])
        .with_primary_key(key_primary());
    let eng_both: StickySessionEngine = StickySessionEngine::compile(cfg_both).unwrap();
    let mut r_both: Request = Request::default();
    r_both.set_path("/api/b".to_owned());
    assert_eq!(
        eng_both.evaluate(&r_both, None).get_action(),
        StickySessionAction::Assigned
    );
    let ip: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 80);
    assert_eq!(
        eng_both.evaluate(&r_both, Some(ip)).get_action(),
        StickySessionAction::Assigned
    );
    set_req_hdr(&mut r_both, "x-tenant-id", "t1");
    assert_eq!(
        eng_both.evaluate(&r_both, Some(ip)).get_action(),
        StickySessionAction::Assigned
    );

    let cfg_mon: StickySessionConfig = StickySessionConfig::monitor_audit()
        .with_backends([StickyBackend::new("m1").with_healthy(false)])
        .with_primary_key(key_primary())
        .with_secondary_key(Some(key_secondary()));
    let eng_mon: StickySessionEngine = StickySessionEngine::compile(cfg_mon).unwrap();
    let mut mon_ctx: Context = Context::default();
    mon_ctx.get_mut_request().set_path("/api/mon".to_owned());
    eng_mon.apply_request_with_peer_at(None, &mut mon_ctx, now);
    eng_mon.apply_response(&mut mon_ctx);
    assert_eq!(
        StickySessionPlugin::summary(&mon_ctx).unwrap().get_action(),
        StickySessionAction::NoHealthyBackend
    );
    assert!(eng_mon.stats().get_monitor_observations() >= 1);
    assert!(eng_mon.set_backend_health("m1", true));
    eng_mon.apply_request_with_peer_at(None, &mut mon_ctx, now);
    let mon_c: String = eng_mon.sign_cookie_value("m1", now + 2000).unwrap();
    set_req_hdr(
        mon_ctx.get_mut_request(),
        COOKIE,
        &format!("{DEFAULT_COOKIE_NAME}={mon_c}"),
    );
    eng_mon.apply_request_with_peer_at(None, &mut mon_ctx, now);
    let mon_sec: String = format_signed_cookie_value("m1", now + 2000, &sec_mid);
    set_req_hdr(
        mon_ctx.get_mut_request(),
        COOKIE,
        &format!("{DEFAULT_COOKIE_NAME}={mon_sec}"),
    );
    eng_mon.apply_request_with_peer_at(None, &mut mon_ctx, now);
    assert!(
        mon_ctx
            .get_request()
            .get_headers()
            .get("x-upstream-backend")
            .is_none()
    );

    let cfg_dis: StickySessionConfig = StickySessionConfig::standard_web()
        .with_enabled(false)
        .with_backends([StickyBackend::new("d1")])
        .with_primary_key(key_primary());
    let eng_dis: StickySessionEngine = StickySessionEngine::compile(cfg_dis).unwrap();
    let mut dis_ctx: Context = Context::default();
    eng_dis.apply_request_with_peer_at(None, &mut dis_ctx, now);
    eng_dis.apply_response(&mut dis_ctx);
    assert_eq!(
        StickySessionPlugin::summary(&dis_ctx).unwrap().get_action(),
        StickySessionAction::Bypassed
    );

    let mut no_plan_ctx: Context = Context::default();
    eng_both.apply_response(&mut no_plan_ctx);
    assert!(load_response_plan(&no_plan_ctx).is_none());

    let mut big_ctx: Context = Context::default();
    for i in 0..20 {
        big_ctx.set_attribute(format!("k{i}"), i);
    }
    big_ctx.get_mut_request().set_path("/api/big".to_owned());
    add_req_hdr(big_ctx.get_mut_request(), COOKIE, "a=1");
    add_req_hdr(big_ctx.get_mut_request(), COOKIE, "b=2");
    eng_both.apply_request_with_peer_at(None, &mut big_ctx, now);
    let held_summary: ArcAnySendSync =
        Arc::clone(big_ctx.get_attributes().get(ATTR_MAP_KEY_SUMMARY).unwrap());
    let held_plan: ArcAnySendSync = Arc::clone(
        big_ctx
            .get_attributes()
            .get(ATTR_MAP_KEY_RESPONSE_PLAN)
            .unwrap(),
    );
    eng_both.apply_request_with_peer_at(None, &mut big_ctx, now + 1);
    drop(held_summary);
    drop(held_plan);
    eng_both.apply_request_with_peer_at(None, &mut big_ctx, now + 2);
    assert!(load_response_plan(&big_ctx).is_some());

    let mut resp: Response = Response::default();
    assert!(merge_vary_cookie(&mut resp));
    assert!(!merge_vary_cookie(&mut resp));
    let mut resp_other: Response = Response::default();
    resp_other.set_header("x-test", "1");
    assert!(merge_vary_cookie(&mut resp_other));
    let mut resp_empty_dq: Response = Response::default();
    let _: Option<VecDeque<String>> = resp_empty_dq
        .get_mut_headers()
        .insert(VARY.to_owned(), VecDeque::new());
    assert!(merge_vary_cookie(&mut resp_empty_dq));
    let mut resp_star: Response = Response::default();
    resp_star.set_header(VARY, "*");
    assert!(!merge_vary_cookie(&mut resp_star));
    let mut resp_ae: Response = Response::default();
    resp_ae.set_header(VARY, "Accept-Encoding");
    assert!(merge_vary_cookie(&mut resp_ae));
    let mut resp_empty: Response = Response::default();
    resp_empty.set_header(VARY, "   ");
    assert!(merge_vary_cookie(&mut resp_empty));
    assert_eq!(
        resp_empty
            .get_headers()
            .get(VARY)
            .and_then(VecDeque::back)
            .map(String::as_str),
        Some(VARY_COOKIE_TOKEN)
    );
}

#[tokio::test]
async fn test_global_plugin_and_hooks_lifecycle() {
    let (mut stream, _client): (Stream, TcpStream) = make_test_stream().await;
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path("/api/items".to_owned());

    assert!(StickySessionPlugin::get().is_none());
    assert!(StickySessionPlugin::stats().is_none());
    assert_eq!(
        StickySessionRequestHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        StickySessionResponseHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let req_hook_uninit: StickySessionRequestHook =
        StickySessionRequestHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        req_hook_uninit.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let resp_hook_uninit: StickySessionResponseHook =
        StickySessionResponseHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        resp_hook_uninit.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );

    let cfg: StickySessionConfig = StickySessionConfig::weighted_canary_pool()
        .with_backends([
            StickyBackend::new("stable").with_weight(9),
            StickyBackend::new("canary").with_weight(1),
        ])
        .with_primary_key(key_primary())
        .with_excluded_paths(["/healthz"]);
    let engine: StickySessionEngine = StickySessionPlugin::init(cfg.clone()).unwrap();
    assert_eq!(
        StickySessionPlugin::init(cfg).unwrap_err(),
        StickySessionError::AlreadyInitialized
    );
    assert!(StickySessionPlugin::get().is_some());

    assert_eq!(
        StickySessionRequestHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        StickySessionResponseHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let summary: StickySessionSummary = StickySessionPlugin::summary(&ctx).unwrap();
    assert_eq!(summary.get_action(), StickySessionAction::Assigned);
    assert!(extract_set_cookie_value(ctx.get_response(), CANARY_COOKIE_NAME).is_some());

    let req_hook: StickySessionRequestHook =
        StickySessionRequestHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        req_hook.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let resp_hook: StickySessionResponseHook =
        StickySessionResponseHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );

    let stats: StickySessionStats = StickySessionPlugin::stats().unwrap();
    assert_eq!(stats.get_total_requests(), 2);
    assert_eq!(engine.stats().get_total_requests(), 2);
}

#[test]
fn test_sticky_session_remaining_branch_edges() {
    assert_eq!(trim_ows(b"   "), b"");
    assert_eq!(
        extract_cookie_value("xxxxxxxxx=1; hl_sticky_extra=2; hl_sticky=ok", b"hl_sticky"),
        Some("ok")
    );
    assert!(!is_valid_backend_id(""));
    assert!(!is_valid_path(""));
    assert!(!is_valid_path("/a;b"));
    assert!(!is_valid_path("/a b"));
    assert!(!is_valid_cookie_domain("a;b"));
    assert!(!is_valid_cookie_domain("a b"));
    assert_eq!(
        action_label(StickySessionAction::Failover),
        ACTION_LABEL_FAILOVER
    );
    for err in [
        StickySessionError::EmptyBackends,
        StickySessionError::TooManyBackends,
        StickySessionError::InvalidBackendId("x".to_owned()),
        StickySessionError::DuplicateBackendId("x".to_owned()),
        StickySessionError::InvalidBackendWeight("x".to_owned()),
        StickySessionError::WeakSigningKey,
        StickySessionError::InvalidCookieName("x".to_owned()),
        StickySessionError::CookieHardeningViolation,
        StickySessionError::InvalidHeaderName("x".to_owned()),
        StickySessionError::InvalidPath("x".to_owned()),
        StickySessionError::InvalidTtl,
        StickySessionError::AlreadyInitialized,
    ] {
        assert!(!format!("{err}").is_empty());
    }
    let (_, (_, _, min_p)): (Box<[Box<str>]>, PrefixExclusionMeta) =
        compile_prefix_exclusions(&["/ab".to_owned(), "/longer".to_owned()]);
    assert_eq!(min_p, 3);

    let attrs_insecure: Box<str> =
        build_set_cookie_attrs(&StickySessionConfig::standard_web().with_secure(false));
    assert!(!attrs_insecure.contains("Secure"));

    let mut req_big: Request = Request::default();
    for idx in 0..20usize {
        set_req_hdr(&mut req_big, &format!("x-pad-{idx}"), "1");
    }
    set_req_hdr(&mut req_big, COOKIE, "unrelated=1");
    let sc1: ScannedStickyHeaders<'_> = scan_sticky_headers(&req_big, b"hl_sticky", None);
    assert!(sc1.cookie_value.is_none());
    let sc2: ScannedStickyHeaders<'_> =
        scan_sticky_headers(&req_big, b"hl_sticky", Some("x-tenant-missing"));
    assert!(sc2.fallback_header.is_none());

    let mut empty_ctx: Context = Context::default();
    let sample_plan: PendingStickyResponsePlan = PendingStickyResponsePlan {
        bypassed: true,
        emit_cookie: false,
        backend_idx: 0,
        exp_unix_secs: 0,
        action: StickySessionAction::Bypassed,
    };
    let sample_eval: EvaluatedSticky = EvaluatedSticky {
        action: StickySessionAction::Bypassed,
        failover_reason: StickyFailoverReason::None,
        backend_idx: None,
        expires_at_unix_secs: 0,
        cookie_issued: false,
        key_rotated: false,
        monitor_only: false,
        plan: sample_plan,
    };
    assert!(StickySessionPlugin::summary(&empty_ctx).is_none());
    stash_evaluated_in_place(&mut empty_ctx, sample_eval, "");
    assert!(load_response_plan(&empty_ctx).is_some());
    assert!(StickySessionPlugin::summary(&empty_ctx).is_some());

    let mut wrong_type_ctx: Context = Context::default();
    let _: Option<ArcAnySendSync> = wrong_type_ctx
        .get_mut_attributes()
        .insert(ATTR_MAP_KEY_SUMMARY.to_owned(), Arc::new(42u32));
    let _: Option<ArcAnySendSync> = wrong_type_ctx
        .get_mut_attributes()
        .insert(ATTR_MAP_KEY_RESPONSE_PLAN.to_owned(), Arc::new(42u32));
    stash_evaluated_in_place(&mut wrong_type_ctx, sample_eval, "app-a");
    assert!(StickySessionPlugin::summary(&wrong_type_ctx).is_some());
    assert!(load_response_plan(&wrong_type_ctx).is_some());
    stash_evaluated_in_place(&mut wrong_type_ctx, sample_eval, "app-b");
    let shared_sum: ArcAnySendSync = Arc::clone(
        wrong_type_ctx
            .get_attributes()
            .get(ATTR_MAP_KEY_SUMMARY)
            .unwrap(),
    );
    let shared_plan: ArcAnySendSync = Arc::clone(
        wrong_type_ctx
            .get_attributes()
            .get(ATTR_MAP_KEY_RESPONSE_PLAN)
            .unwrap(),
    );
    stash_evaluated_in_place(&mut wrong_type_ctx, sample_eval, "app-b");
    drop(shared_sum);
    drop(shared_plan);
    assert_eq!(
        StickySessionPlugin::summary(&wrong_type_ctx)
            .unwrap()
            .get_backend_id(),
        "app-b"
    );

    let mut big_ctx: Context = Context::default();
    for idx in 0..20usize {
        let _: Option<ArcAnySendSync> = big_ctx
            .get_mut_attributes()
            .insert(format!("pad-{idx}"), Arc::new(idx));
    }
    assert!(StickySessionPlugin::summary(&big_ctx).is_none());
    let _: Option<ArcAnySendSync> = big_ctx
        .get_mut_attributes()
        .insert(ATTR_MAP_KEY_SUMMARY.to_owned(), Arc::new(42u32));
    let _: Option<ArcAnySendSync> = big_ctx
        .get_mut_attributes()
        .insert(ATTR_MAP_KEY_RESPONSE_PLAN.to_owned(), Arc::new(42u32));
    stash_evaluated_in_place(&mut big_ctx, sample_eval, "app-a");
    stash_evaluated_in_place(&mut big_ctx, sample_eval, "app-b");
    stash_evaluated_in_place(&mut big_ctx, sample_eval, "app-b");
    assert_eq!(
        StickySessionPlugin::summary(&big_ctx)
            .unwrap()
            .get_backend_id(),
        "app-b"
    );

    let host_insec: StickySessionConfig = StickySessionConfig::standard_web()
        .with_backends([StickyBackend::new("a")])
        .with_primary_key(key_primary())
        .with_cookie_name("__Host-sid")
        .with_secure(false);
    assert_eq!(
        StickySessionEngine::compile(host_insec).unwrap_err(),
        StickySessionError::CookieHardeningViolation
    );
    let host_bad_path: StickySessionConfig = StickySessionConfig::standard_web()
        .with_backends([StickyBackend::new("a")])
        .with_primary_key(key_primary())
        .with_cookie_name("__Host-sid")
        .with_secure(true)
        .with_cookie_path("/api");
    assert_eq!(
        StickySessionEngine::compile(host_bad_path).unwrap_err(),
        StickySessionError::CookieHardeningViolation
    );
    let sec_ok: StickySessionConfig = StickySessionConfig::standard_web()
        .with_backends([StickyBackend::new("a")])
        .with_primary_key(key_primary())
        .with_cookie_name("__Secure-sid")
        .with_secure(true);
    assert!(StickySessionEngine::compile(sec_ok).is_ok());

    let eng_ex: StickySessionEngine = StickySessionEngine::compile(
        StickySessionConfig::standard_web()
            .with_backends([StickyBackend::new("a")])
            .with_primary_key(key_primary())
            .with_excluded_paths(["/healthz"])
            .with_excluded_prefixes(["/internal"]),
    )
    .unwrap();
    assert!(!eng_ex.is_path_excluded("/"));
    assert!(!eng_ex.is_path_excluded("/hellozz"));
    let many_ex: Vec<String> = (0..10usize)
        .map(|i: usize| format!("/exc-{i:02}"))
        .collect();
    let eng_many_ex: StickySessionEngine = StickySessionEngine::compile(
        StickySessionConfig::standard_web()
            .with_backends([StickyBackend::new("a")])
            .with_primary_key(key_primary())
            .with_excluded_paths(many_ex),
    )
    .unwrap();
    assert!(!eng_many_ex.is_path_excluded("/exc-99"));

    let now: u64 = 1_700_000_000;
    let long_id_cookie: String = format!("{}.{}.{}", "a".repeat(65), now + 100, "A".repeat(43));
    assert!(matches!(
        eng_ex.verify_cookie_value(&long_id_cookie, now),
        CookieVerifyOutcome::Invalid
    ));
    let bad_sig_no_sec: String = format!("a.{}.{}", now + 100, "A".repeat(43));
    assert!(matches!(
        eng_ex.verify_cookie_value(&bad_sig_no_sec, now),
        CookieVerifyOutcome::Invalid
    ));

    let eng_ws_hdr: StickySessionEngine = StickySessionEngine::compile(
        StickySessionConfig::standard_web()
            .with_backends([StickyBackend::new("a")])
            .with_primary_key(key_primary())
            .with_fallback(AffinityFallback::Header("X-Tenant".to_owned())),
    )
    .unwrap();
    let mut r_ws: Request = Request::default();
    r_ws.set_path("/api".to_owned());
    set_req_hdr(&mut r_ws, "x-tenant", "   ");
    assert_eq!(
        eng_ws_hdr.evaluate(&r_ws, None).get_action(),
        StickySessionAction::Assigned
    );

    let eng_ws_both: StickySessionEngine = StickySessionEngine::compile(
        StickySessionConfig::strict_secure_api()
            .with_backends([StickyBackend::new("a")])
            .with_primary_key(key_primary())
            .with_fallback(AffinityFallback::HeaderOrClientIp("X-Tenant".to_owned())),
    )
    .unwrap();
    assert_eq!(
        eng_ws_both.evaluate(&r_ws, None).get_action(),
        StickySessionAction::Assigned
    );

    let eng_drain_ok: StickySessionEngine = StickySessionEngine::compile(
        StickySessionConfig::standard_web()
            .with_backends([StickyBackend::new("d1").with_draining(true)])
            .with_primary_key(key_primary())
            .with_secondary_key(Some(key_secondary()))
            .with_allow_draining_affinity(true)
            .with_renew_window_secs(0)
            .with_inject_upstream_header(false)
            .with_emit_diagnostic_header(false)
            .with_excluded_paths(["/skip"]),
    )
    .unwrap();
    let prim_drain: String = eng_drain_ok.sign_cookie_value("d1", now + 1000).unwrap();
    let mut ctx_d: Context = Context::default();
    ctx_d.get_mut_request().set_path("/api".to_owned());
    set_req_hdr(
        ctx_d.get_mut_request(),
        COOKIE,
        &format!("{DEFAULT_COOKIE_NAME}={prim_drain}"),
    );
    eng_drain_ok.apply_request_with_peer_at(None, &mut ctx_d, now);
    assert_eq!(
        StickySessionPlugin::summary(&ctx_d).unwrap().get_action(),
        StickySessionAction::Pinned
    );
    assert!(
        ctx_d
            .get_request()
            .get_headers()
            .get("x-upstream-backend")
            .is_none()
    );

    let sec_mid: HmacSha256Midstate = build_hmac_midstate(&key_secondary());
    let sec_drain: String = format_signed_cookie_value("d1", now + 1000, &sec_mid);
    set_req_hdr(
        ctx_d.get_mut_request(),
        COOKIE,
        &format!("{DEFAULT_COOKIE_NAME}={sec_drain}"),
    );
    eng_drain_ok.apply_request_with_peer_at(None, &mut ctx_d, now);
    assert_eq!(
        StickySessionPlugin::summary(&ctx_d).unwrap().get_action(),
        StickySessionAction::Rotated
    );

    let mut ctx_skip: Context = Context::default();
    ctx_skip.get_mut_request().set_path("/skip".to_owned());
    eng_drain_ok.apply_request_with_peer_at(None, &mut ctx_skip, now);
    eng_drain_ok.apply_response(&mut ctx_skip);
    assert!(
        ctx_skip
            .get_response()
            .get_headers()
            .get("x-sticky-session")
            .is_none()
    );

    let eng_mon_vary: StickySessionEngine = StickySessionEngine::compile(
        StickySessionConfig::monitor_audit()
            .with_backends([StickyBackend::new("mv1")])
            .with_primary_key(key_primary())
            .with_emit_vary_cookie(true),
    )
    .unwrap();
    let mut ctx_mv: Context = Context::default();
    ctx_mv.set_attribute("unrelated_sticky_attr", 1u8);
    ctx_mv.get_mut_request().set_path("/api".to_owned());
    eng_mon_vary.apply_request_with_peer_at(None, &mut ctx_mv, now);
    eng_mon_vary.apply_response(&mut ctx_mv);
    assert!(ctx_mv.get_response().get_headers().get(VARY).is_none());

    let mut req_hdr_multi: Request = Request::default();
    let _: Option<VecDeque<String>> = req_hdr_multi.get_mut_headers().insert(
        "x-upstream-backend".to_owned(),
        VecDeque::from(["old1".to_owned(), "old2".to_owned()]),
    );
    set_request_header_value(&mut req_hdr_multi, "x-upstream-backend", "app-a");
    set_request_header_value(&mut req_hdr_multi, "x-upstream-backend", "app-a");
    set_request_header_value(&mut req_hdr_multi, "x-upstream-backend", "app-b");
    assert_eq!(
        req_hdr_multi
            .get_headers()
            .get("x-upstream-backend")
            .unwrap()
            .len(),
        1
    );
    let mut ctx_one_slot: Context = Context::default();
    let _: Option<ArcAnySendSync> = ctx_one_slot
        .get_mut_attributes()
        .insert(ATTR_MAP_KEY_SUMMARY.to_owned(), Arc::new(1u8));
    stash_evaluated_in_place(&mut ctx_one_slot, sample_eval, "app-a");
    let mut ctx_only_plan: Context = Context::default();
    let _: Option<ArcAnySendSync> = ctx_only_plan
        .get_mut_attributes()
        .insert(ATTR_MAP_KEY_RESPONSE_PLAN.to_owned(), Arc::new(1u8));
    stash_evaluated_in_place(&mut ctx_only_plan, sample_eval, "app-a");
    let mut ctx_big_only_sum: Context = Context::default();
    for idx in 0..20usize {
        let _: Option<ArcAnySendSync> = ctx_big_only_sum
            .get_mut_attributes()
            .insert(format!("bpad-{idx}"), Arc::new(idx));
    }
    let _: Option<ArcAnySendSync> = ctx_big_only_sum
        .get_mut_attributes()
        .insert(ATTR_MAP_KEY_SUMMARY.to_owned(), Arc::new(1u8));
    stash_evaluated_in_place(&mut ctx_big_only_sum, sample_eval, "app-a");
}
