use super::*;

fn build_rt() -> Runtime {
    Builder::new_current_thread().enable_all().build().unwrap()
}

fn make_ctx(method: Method, path: &str, headers: &[(&str, &str)]) -> Context {
    let mut req: Request = Request::default();
    req.set_method(method);
    req.set_path(path.to_owned());
    req.set_version(HttpVersion::Http1_1);
    for (k, v) in headers.iter() {
        req.get_mut_headers()
            .entry((*k).to_owned())
            .or_default()
            .push_back((*v).to_owned());
    }
    let mut ctx: Context = Context::default();
    ctx.set_request(req);
    ctx
}

async fn make_connected_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client_task: JoinHandle<TcpStream> =
        spawn(async move { TcpStream::connect(addr).await.unwrap() });
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let client_tcp: TcpStream = client_task.await.unwrap();
    let stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    (stream, client_tcp)
}

#[test]
fn test_presets_builders_and_validation_errors() {
    let def_cfg: ReplayGuardConfig = ReplayGuardConfig::default();
    assert_eq!(
        def_cfg,
        ReplayGuardConfig::from_preset(ReplayGuardPreset::StrictApiMutations)
    );
    assert!(def_cfg.get_enabled());
    assert!(!def_cfg.get_monitor_only());
    assert_eq!(def_cfg.get_protected_methods(), METHOD_MASK_MUTATIONS);
    let pay: ReplayGuardConfig =
        ReplayGuardConfig::from_preset(ReplayGuardPreset::PaymentHighAssurance);
    assert_eq!(pay.get_nonce_format(), NonceFormat::Hex);
    assert_eq!(pay.get_min_nonce_len(), 24);
    assert_eq!(pay.get_timestamp_unit(), TimestampUnit::Milliseconds);
    assert_eq!(pay.get_max_age_secs(), 60);
    assert_eq!(pay.get_max_future_skew_secs(), 5);
    assert!(pay.get_emit_diagnostic_header());
    let hook: ReplayGuardConfig =
        ReplayGuardConfig::from_preset(ReplayGuardPreset::WebhookAntiReplay);
    assert_eq!(hook.get_protected_methods(), METHOD_BIT_POST);
    assert_eq!(hook.get_min_nonce_len(), 8);
    assert_eq!(hook.get_timestamp_unit(), TimestampUnit::Seconds);
    assert_eq!(hook.get_max_future_skew_secs(), 60);
    assert_eq!(*hook.get_scope(), ReplayScope::None);
    let audit: ReplayGuardConfig = ReplayGuardConfig::from_preset(ReplayGuardPreset::AuditOnly);
    assert!(audit.get_monitor_only());
    assert!(audit.get_emit_diagnostic_header());
    let disabled: ReplayGuardConfig = ReplayGuardConfig::from_preset(ReplayGuardPreset::Disabled);
    assert!(!disabled.get_enabled());
    let custom: ReplayGuardConfig = ReplayGuardConfig::default()
        .with_enabled(true)
        .with_monitor_only(false)
        .with_protected_methods(METHOD_MASK_ALL)
        .with_nonce_header("X-Req-Nonce")
        .with_timestamp_header("X-Req-Ts")
        .with_nonce_format(NonceFormat::Base64Url)
        .with_nonce_length_bounds(8, 64)
        .with_timestamp_unit(TimestampUnit::Auto)
        .with_max_age_secs(120)
        .with_max_future_skew_secs(15)
        .with_max_tracked_nonces(1024)
        .with_scope(ReplayScope::Header("X-Tenant-Id".to_owned()))
        .with_excluded_path("/health")
        .with_excluded_prefix("/public")
        .with_emit_diagnostic_header(true)
        .with_diagnostic_header("X-Replay-Diag")
        .with_reject_content_type("application/json")
        .with_reject_bodies(b"bad".to_vec(), b"ts".to_vec(), b"dup".to_vec());
    let compiled: ReplayGuardEngine = ReplayGuardEngine::compile(custom).unwrap();
    let dbg: String = format!("{compiled:?}");
    assert!(dbg.contains("ReplayGuardEngine"));
    assert!(dbg.contains("max_age_secs: 120"));
    assert_eq!(ReplayGuardAction::Allowed.as_label(), ACTION_LABEL_ALLOWED);
    assert_eq!(
        ReplayGuardAction::Bypassed.as_label(),
        ACTION_LABEL_BYPASSED
    );
    assert_eq!(
        ReplayGuardAction::MonitorViolation.as_label(),
        ACTION_LABEL_MONITOR_VIOLATION
    );
    assert_eq!(
        ReplayGuardAction::RejectedBadRequest.as_label(),
        ACTION_LABEL_REJECTED_BAD_REQUEST
    );
    assert_eq!(
        ReplayGuardAction::RejectedTimestamp.as_label(),
        ACTION_LABEL_REJECTED_TIMESTAMP
    );
    assert_eq!(
        ReplayGuardAction::RejectedReplay.as_label(),
        ACTION_LABEL_REJECTED_REPLAY
    );
    let err_nonce: ReplayGuardError =
        ReplayGuardEngine::compile(ReplayGuardConfig::default().with_nonce_header("")).unwrap_err();
    assert!(matches!(err_nonce, ReplayGuardError::InvalidHeaderName(_)));
    assert!(
        err_nonce
            .to_string()
            .contains("invalid replay-guard header name")
    );
    let err_ts: ReplayGuardError =
        ReplayGuardEngine::compile(ReplayGuardConfig::default().with_timestamp_header("bad hdr"))
            .unwrap_err();
    assert!(matches!(err_ts, ReplayGuardError::InvalidHeaderName(_)));
    let err_diag: ReplayGuardError =
        ReplayGuardEngine::compile(ReplayGuardConfig::default().with_diagnostic_header("bad\nhdr"))
            .unwrap_err();
    assert!(matches!(err_diag, ReplayGuardError::InvalidHeaderName(_)));
    let err_scope: ReplayGuardError = ReplayGuardEngine::compile(
        ReplayGuardConfig::default().with_scope(ReplayScope::Header("bad:hdr".to_owned())),
    )
    .unwrap_err();
    assert!(matches!(err_scope, ReplayGuardError::InvalidHeaderName(_)));
    let err_ct_empty: ReplayGuardError =
        ReplayGuardEngine::compile(ReplayGuardConfig::default().with_reject_content_type(""))
            .unwrap_err();
    assert!(matches!(
        err_ct_empty,
        ReplayGuardError::InvalidHeaderValue(_)
    ));
    assert!(
        err_ct_empty
            .to_string()
            .contains("invalid replay-guard header value")
    );
    let err_ct_ctl: ReplayGuardError = ReplayGuardEngine::compile(
        ReplayGuardConfig::default().with_reject_content_type("text/plain\r\nx: 1"),
    )
    .unwrap_err();
    assert!(matches!(
        err_ct_ctl,
        ReplayGuardError::InvalidHeaderValue(_)
    ));
    let err_bounds_0: ReplayGuardError =
        ReplayGuardEngine::compile(ReplayGuardConfig::default().with_nonce_length_bounds(0, 16))
            .unwrap_err();
    assert_eq!(err_bounds_0, ReplayGuardError::InvalidNonceBounds);
    assert!(err_bounds_0.to_string().contains("nonce length bounds"));
    let err_bounds_inv: ReplayGuardError =
        ReplayGuardEngine::compile(ReplayGuardConfig::default().with_nonce_length_bounds(32, 16))
            .unwrap_err();
    assert_eq!(err_bounds_inv, ReplayGuardError::InvalidNonceBounds);
    let err_bounds_max: ReplayGuardError = ReplayGuardEngine::compile(
        ReplayGuardConfig::default().with_nonce_length_bounds(16, MAX_ALLOWED_NONCE_LEN + 1),
    )
    .unwrap_err();
    assert_eq!(err_bounds_max, ReplayGuardError::InvalidNonceBounds);
    let err_age: ReplayGuardError =
        ReplayGuardEngine::compile(ReplayGuardConfig::default().with_max_age_secs(0)).unwrap_err();
    assert_eq!(err_age, ReplayGuardError::InvalidWindowOrCapacity);
    assert!(err_age.to_string().contains("max_age_secs"));
    let err_cap: ReplayGuardError =
        ReplayGuardEngine::compile(ReplayGuardConfig::default().with_max_tracked_nonces(0))
            .unwrap_err();
    assert_eq!(err_cap, ReplayGuardError::InvalidWindowOrCapacity);
    let err_path: ReplayGuardError =
        ReplayGuardEngine::compile(ReplayGuardConfig::default().with_excluded_path("no-slash"))
            .unwrap_err();
    assert!(matches!(err_path, ReplayGuardError::InvalidPath(_)));
    assert!(err_path.to_string().contains("invalid replay-guard path"));
    let err_path_ctl: ReplayGuardError =
        ReplayGuardEngine::compile(ReplayGuardConfig::default().with_excluded_path("/bad\x7fpath"))
            .unwrap_err();
    assert!(matches!(err_path_ctl, ReplayGuardError::InvalidPath(_)));
    let err_pref: ReplayGuardError =
        ReplayGuardEngine::compile(ReplayGuardConfig::default().with_excluded_prefix("/bad\npath"))
            .unwrap_err();
    assert!(matches!(err_pref, ReplayGuardError::InvalidPath(_)));
    assert!(
        ReplayGuardError::AlreadyInitialized
            .to_string()
            .contains("already initialized")
    );
    let err_ref: &dyn Error = &ReplayGuardError::AlreadyInitialized;
    assert!(err_ref.source().is_none());
}

#[test]
fn test_simd_and_scalar_nonce_validation_exhaustive_bytes() {
    for b in 0u8..=255u8 {
        let expect_print: bool = (PRINTABLE_MIN..=PRINTABLE_MAX).contains(&b);
        let expect_hex: bool = b.is_ascii_hexdigit();
        let expect_b64: bool = b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
        let short_buf: [u8; 4] = [b'a', b'0', b, b'f'];
        assert_eq!(
            is_valid_nonce_bytes(&short_buf, NonceFormat::PrintableToken),
            expect_print
        );
        assert_eq!(
            is_valid_nonce_bytes(&short_buf, NonceFormat::Hex),
            expect_hex
        );
        assert_eq!(
            is_valid_nonce_bytes(&short_buf, NonceFormat::Base64Url),
            expect_b64
        );
        let mut exact16: [u8; 16] = [b'a'; 16];
        exact16[7] = b;
        assert_eq!(
            is_valid_nonce_bytes(&exact16, NonceFormat::PrintableToken),
            expect_print
        );
        assert_eq!(is_valid_nonce_bytes(&exact16, NonceFormat::Hex), expect_hex);
        assert_eq!(
            is_valid_nonce_bytes(&exact16, NonceFormat::Base64Url),
            expect_b64
        );
        let mut head36: [u8; 36] = [b'9'; 36];
        head36[3] = b;
        assert_eq!(
            is_valid_nonce_bytes(&head36, NonceFormat::PrintableToken),
            expect_print
        );
        assert_eq!(is_valid_nonce_bytes(&head36, NonceFormat::Hex), expect_hex);
        assert_eq!(
            is_valid_nonce_bytes(&head36, NonceFormat::Base64Url),
            expect_b64
        );
        let mut tail36: [u8; 36] = [b'F'; 36];
        tail36[35] = b;
        assert_eq!(
            is_valid_nonce_bytes(&tail36, NonceFormat::PrintableToken),
            expect_print
        );
        assert_eq!(is_valid_nonce_bytes(&tail36, NonceFormat::Hex), expect_hex);
        assert_eq!(
            is_valid_nonce_bytes(&tail36, NonceFormat::Base64Url),
            expect_b64
        );
    }
    assert!(is_valid_nonce_scalar(
        b"0123456789abcdefABCDEF",
        NonceFormat::Hex
    ));
    assert!(is_valid_nonce_scalar(b"azAZ09-_", NonceFormat::Base64Url));
    assert!(is_valid_nonce_scalar(
        b"!~token#1",
        NonceFormat::PrintableToken
    ));
}

#[test]
fn test_swar_timestamp_hashing_and_low_level_helpers() {
    assert_eq!(parse_8_digits_swar(b"12345678"), Some(12_345_678));
    assert_eq!(parse_8_digits_swar(b"00000000"), Some(0));
    assert_eq!(parse_8_digits_swar(b"1234a678"), None);
    assert_eq!(parse_8_digits_swar(b"1234:678"), None);
    assert_eq!(parse_8_digits_swar(b"1234/678"), None);
    assert_eq!(
        parse_unix_timestamp_ms(" 1700000000\t", TimestampUnit::Auto),
        Some(1_700_000_000_000)
    );
    assert_eq!(
        parse_unix_timestamp_ms("1700000000123", TimestampUnit::Auto),
        Some(1_700_000_000_123)
    );
    assert_eq!(
        parse_unix_timestamp_ms("1700000000", TimestampUnit::Seconds),
        Some(1_700_000_000_000)
    );
    assert_eq!(
        parse_unix_timestamp_ms("1700000000123", TimestampUnit::Milliseconds),
        Some(1_700_000_000_123)
    );
    assert_eq!(
        parse_unix_timestamp_ms("42", TimestampUnit::Milliseconds),
        Some(42)
    );
    assert_eq!(parse_unix_timestamp_ms("", TimestampUnit::Auto), None);
    assert_eq!(parse_unix_timestamp_ms("   ", TimestampUnit::Auto), None);
    assert_eq!(
        parse_unix_timestamp_ms("123456789012345678901", TimestampUnit::Auto),
        None
    );
    assert_eq!(
        parse_unix_timestamp_ms("17000000x0", TimestampUnit::Auto),
        None
    );
    assert_eq!(
        parse_unix_timestamp_ms("1700x00000", TimestampUnit::Auto),
        None
    );
    assert_eq!(
        parse_unix_timestamp_ms("99999999999999999999", TimestampUnit::Milliseconds),
        None
    );
    assert_eq!(
        parse_unix_timestamp_ms("18446744073709551616", TimestampUnit::Milliseconds),
        None
    );
    assert_eq!(
        parse_unix_timestamp_ms("18446744073709551615", TimestampUnit::Seconds),
        None
    );
    assert_eq!(system_time_to_millis(UNIX_EPOCH), 0);
    assert_eq!(
        system_time_to_millis(UNIX_EPOCH.checked_sub(Duration::from_secs(1)).unwrap()),
        0
    );
    assert!(current_unix_millis() > 0);
    assert_eq!(method_to_bit(&Method::Get), METHOD_BIT_GET);
    assert_eq!(method_to_bit(&Method::Head), METHOD_BIT_HEAD);
    assert_eq!(method_to_bit(&Method::Post), METHOD_BIT_POST);
    assert_eq!(method_to_bit(&Method::Put), METHOD_BIT_PUT);
    assert_eq!(method_to_bit(&Method::Patch), METHOD_BIT_PATCH);
    assert_eq!(method_to_bit(&Method::Delete), METHOD_BIT_DELETE);
    assert_eq!(method_to_bit(&Method::Options), METHOD_BIT_OPTIONS);
    assert_eq!(method_to_bit(&Method::Connect), METHOD_BIT_CONNECT);
    assert_eq!(method_to_bit(&Method::Trace), METHOD_BIT_TRACE);
    assert_eq!(
        method_to_bit(&Method::Unknown("CUSTOM".to_owned())),
        METHOD_BIT_OTHER
    );
    assert_eq!(
        normalize_route_path(concat!(" /api/v1/", "/", "/ ")).unwrap(),
        "/api/v1"
    );
    assert_eq!(normalize_route_path(concat!("/", "/", "/")).unwrap(), "/");
    assert!(matches_segment_prefix(b"/anything", b"/"));
    assert!(matches_segment_prefix(b"/api", b"/api"));
    assert!(matches_segment_prefix(b"/api/v1", b"/api"));
    assert!(!matches_segment_prefix(b"/apiv2", b"/api"));
    assert!(!matches_segment_prefix(b"/a", b"/api"));
    let v4_addr: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 443);
    let mapped_v6: SocketAddr =
        SocketAddr::new(IpAddr::V6(Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped()), 443);
    let pure_v6: SocketAddr = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        443,
    );
    let h_v4: u64 = compute_ip_scoped_nonce_hash(Some(v4_addr), b"0123456789abcdef0123456789");
    let h_mapped: u64 =
        compute_ip_scoped_nonce_hash(Some(mapped_v6), b"0123456789abcdef0123456789");
    let h_v6: u64 = compute_ip_scoped_nonce_hash(Some(pure_v6), b"0123456789abcdef0123456789");
    let h_none: u64 = compute_ip_scoped_nonce_hash(None, b"0123456789abcdef0123456789");
    assert_eq!(h_v4, h_mapped);
    assert_ne!(h_v4, h_v6);
    assert_ne!(h_v4, h_none);
    assert_ne!(h_v4, 0);
    let h_short: u64 = compute_scoped_nonce_hash(b"t1", b"short");
    let h_mid: u64 = compute_scoped_nonce_hash(b"tenant-012345", b"0123456789ab");
    assert_ne!(h_short, h_mid);
    assert!(is_valid_header_value("text/plain;\tcharset=utf-8"));
    let mut ctx_headers_small: Context = make_ctx(
        Method::Post,
        "/p",
        &[("x-nonce", "n1"), ("x-timestamp", "100")],
    );
    let scan_small: ScannedReplayHeaders<'_> = scan_replay_headers(
        ctx_headers_small.get_request().get_headers(),
        "x-nonce",
        "x-timestamp",
        Some("x-nonce"),
    );
    assert_eq!(scan_small.nonce, Some("n1"));
    assert_eq!(scan_small.timestamp, Some("100"));
    assert_eq!(scan_small.scope_header, Some("n1"));
    ctx_headers_small
        .get_mut_request()
        .get_mut_headers()
        .entry("x-extra".to_owned())
        .or_default()
        .push_back("e1".to_owned());
    let scan_big: ScannedReplayHeaders<'_> = scan_replay_headers(
        ctx_headers_small.get_request().get_headers(),
        "x-nonce",
        "x-timestamp",
        Some("x-extra"),
    );
    assert_eq!(scan_big.nonce, Some("n1"));
    assert_eq!(scan_big.timestamp, Some("100"));
    assert_eq!(scan_big.scope_header, Some("e1"));
}

#[test]
fn test_shard_lifecycle_eviction_expiry_and_poison_recovery() {
    let shard: ReplayShard = ReplayShard::new(2);
    assert_eq!(shard.check_and_insert(11, 1_000, 500, 2), (false, false));
    assert_eq!(shard.check_and_insert(11, 1_200, 500, 2), (true, false));
    assert_eq!(shard.check_and_insert(22, 1_250, 500, 2), (false, false));
    assert_eq!(shard.check_and_insert(33, 1_300, 500, 2), (false, true));
    assert_eq!(shard.check_and_insert(11, 1_350, 500, 2), (false, true));
    assert_eq!(shard.check_and_insert(33, 2_000, 500, 2), (false, false));
    assert_eq!(shard.check_and_insert(44, 2_100, 500, 2), (false, false));
    shard.clear();
    assert_eq!(shard.check_and_insert(44, 2_100, 500, 2), (false, false));
    let _: Result<(), Box<dyn Any + Send>> = catch_unwind(AssertUnwindSafe(|| {
        let _guard: MutexGuard<'_, ReplayShardTable> = shard.entries.lock().unwrap();
        panic!("poison shard");
    }));
    assert_eq!(shard.check_and_insert(55, 2_200, 500, 2), (false, false));
    shard.clear();
}

#[test]
fn test_engine_evaluation_exclusions_scopes_monitor_and_slot_reuse() {
    let now_ms: u64 = 1_700_000_000_000;
    let disabled: ReplayGuardEngine =
        ReplayGuardEngine::compile(ReplayGuardConfig::from_preset(ReplayGuardPreset::Disabled))
            .unwrap();
    let mut ctx_dis: Context = make_ctx(Method::Post, "/pay", &[]);
    let sum_dis: ReplayGuardSummary = disabled.evaluate_with_peer_at_ms(None, &mut ctx_dis, now_ms);
    assert_eq!(sum_dis.get_action(), ReplayGuardAction::Bypassed);
    assert_eq!(disabled.metrics().get_bypassed(), 1);

    let mut excl_small_cfg: ReplayGuardConfig = ReplayGuardConfig::default()
        .with_excluded_path("/")
        .with_excluded_path("/health")
        .with_excluded_prefix("/public");
    let excl_small_eng: ReplayGuardEngine = ReplayGuardEngine::compile(excl_small_cfg).unwrap();
    let mut ctx_root: Context = make_ctx(Method::Post, "/", &[]);
    assert_eq!(
        excl_small_eng
            .evaluate_with_peer_at_ms(None, &mut ctx_root, now_ms)
            .get_action(),
        ReplayGuardAction::Bypassed
    );
    let mut ctx_health: Context = make_ctx(Method::Post, "/health", &[]);
    assert_eq!(
        excl_small_eng
            .evaluate_with_peer_at_ms(None, &mut ctx_health, now_ms)
            .get_action(),
        ReplayGuardAction::Bypassed
    );
    let mut ctx_pub: Context = make_ctx(Method::Post, "/public/assets", &[]);
    assert_eq!(
        excl_small_eng
            .evaluate_with_peer_at_ms(None, &mut ctx_pub, now_ms)
            .get_action(),
        ReplayGuardAction::Bypassed
    );
    let mut ctx_get: Context = make_ctx(Method::Get, "/orders", &[]);
    assert_eq!(
        excl_small_eng
            .evaluate_with_peer_at_ms(None, &mut ctx_get, now_ms)
            .get_action(),
        ReplayGuardAction::Bypassed
    );
    let mut ctx_miss_exact: Context = make_ctx(Method::Post, "/healthz", &[]);
    assert_eq!(
        excl_small_eng
            .evaluate_with_peer_at_ms(None, &mut ctx_miss_exact, now_ms)
            .get_action(),
        ReplayGuardAction::RejectedBadRequest
    );

    excl_small_cfg = ReplayGuardConfig::default().with_excluded_prefix("/");
    let root_pref_eng: ReplayGuardEngine = ReplayGuardEngine::compile(excl_small_cfg).unwrap();
    let mut ctx_any: Context = make_ctx(Method::Post, "/anything", &[]);
    assert_eq!(
        root_pref_eng
            .evaluate_with_peer_at_ms(None, &mut ctx_any, now_ms)
            .get_action(),
        ReplayGuardAction::Bypassed
    );

    let mut large_excl_cfg: ReplayGuardConfig = ReplayGuardConfig::default();
    for i in 0usize..10usize {
        large_excl_cfg = large_excl_cfg.with_excluded_path(format!("/skip-{i}"));
    }
    let large_excl_eng: ReplayGuardEngine = ReplayGuardEngine::compile(large_excl_cfg).unwrap();
    let mut ctx_large_hit: Context = make_ctx(Method::Post, "/skip-5", &[]);
    assert_eq!(
        large_excl_eng
            .evaluate_with_peer_at_ms(None, &mut ctx_large_hit, now_ms)
            .get_action(),
        ReplayGuardAction::Bypassed
    );
    let mut ctx_large_miss: Context = make_ctx(Method::Post, "/skip-x", &[]);
    assert_eq!(
        large_excl_eng
            .evaluate_with_peer_at_ms(None, &mut ctx_large_miss, now_ms)
            .get_action(),
        ReplayGuardAction::RejectedBadRequest
    );

    let engine: ReplayGuardEngine = ReplayGuardEngine::compile(
        ReplayGuardConfig::default()
            .with_nonce_format(NonceFormat::Hex)
            .with_nonce_length_bounds(16, 32)
            .with_max_age_secs(60)
            .with_max_future_skew_secs(10)
            .with_max_tracked_nonces(64)
            .with_scope(ReplayScope::ClientIp)
            .with_emit_diagnostic_header(true),
    )
    .unwrap();
    let peer_a: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 5000);
    let peer_b: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 5000);
    let mut ctx_missing_nonce: Context = make_ctx(Method::Post, "/pay", &[]);
    assert_eq!(
        engine
            .evaluate_with_peer_at_ms(Some(peer_a), &mut ctx_missing_nonce, now_ms)
            .get_reason(),
        ReplayRejectReason::MissingNonce
    );
    let mut ctx_short_nonce: Context = make_ctx(
        Method::Post,
        "/pay",
        &[("x-nonce", "abcdef"), ("x-timestamp", "1700000000")],
    );
    assert_eq!(
        engine
            .evaluate_with_peer_at_ms(Some(peer_a), &mut ctx_short_nonce, now_ms)
            .get_reason(),
        ReplayRejectReason::MalformedNonce
    );
    let mut ctx_long_nonce: Context = make_ctx(
        Method::Post,
        "/pay",
        &[
            ("x-nonce", "0123456789abcdef0123456789abcdef00"),
            ("x-timestamp", "1700000000"),
        ],
    );
    assert_eq!(
        engine
            .evaluate_with_peer_at_ms(Some(peer_a), &mut ctx_long_nonce, now_ms)
            .get_reason(),
        ReplayRejectReason::MalformedNonce
    );
    let mut ctx_bad_chars: Context = make_ctx(
        Method::Post,
        "/pay",
        &[
            ("x-nonce", "zzzzzzzzzzzzzzzz"),
            ("x-timestamp", "1700000000"),
        ],
    );
    assert_eq!(
        engine
            .evaluate_with_peer_at_ms(Some(peer_a), &mut ctx_bad_chars, now_ms)
            .get_reason(),
        ReplayRejectReason::MalformedNonce
    );
    let mut ctx_missing_ts: Context =
        make_ctx(Method::Post, "/pay", &[("x-nonce", "0123456789abcdef")]);
    assert_eq!(
        engine
            .evaluate_with_peer_at_ms(Some(peer_a), &mut ctx_missing_ts, now_ms)
            .get_reason(),
        ReplayRejectReason::MissingTimestamp
    );
    let mut ctx_bad_ts: Context = make_ctx(
        Method::Post,
        "/pay",
        &[
            ("x-nonce", "0123456789abcdef"),
            ("x-timestamp", "not-a-num"),
        ],
    );
    assert_eq!(
        engine
            .evaluate_with_peer_at_ms(Some(peer_a), &mut ctx_bad_ts, now_ms)
            .get_reason(),
        ReplayRejectReason::MalformedTimestamp
    );
    let mut ctx_old_ts: Context = make_ctx(
        Method::Post,
        "/pay",
        &[
            ("x-nonce", "0123456789abcdef"),
            ("x-timestamp", "1699999900"),
        ],
    );
    let sum_old: ReplayGuardSummary =
        engine.evaluate_with_peer_at_ms(Some(peer_a), &mut ctx_old_ts, now_ms);
    assert_eq!(sum_old.get_action(), ReplayGuardAction::RejectedTimestamp);
    assert_eq!(sum_old.get_reason(), ReplayRejectReason::TimestampExpired);
    let mut ctx_future_ts: Context = make_ctx(
        Method::Post,
        "/pay",
        &[
            ("x-nonce", "0123456789abcdef"),
            ("x-timestamp", "1700000030"),
        ],
    );
    let sum_fut: ReplayGuardSummary =
        engine.evaluate_with_peer_at_ms(Some(peer_a), &mut ctx_future_ts, now_ms);
    assert_eq!(sum_fut.get_action(), ReplayGuardAction::RejectedTimestamp);
    assert_eq!(sum_fut.get_reason(), ReplayRejectReason::TimestampInFuture);
    let mut ctx_ok: Context = make_ctx(
        Method::Post,
        "/pay",
        &[
            ("x-nonce", "0123456789abcdef"),
            ("x-timestamp", "1700000000"),
        ],
    );
    let sum_ok: ReplayGuardSummary =
        engine.evaluate_with_peer_at_ms(Some(peer_a), &mut ctx_ok, now_ms);
    assert_eq!(sum_ok.get_action(), ReplayGuardAction::Allowed);
    assert_eq!(sum_ok.get_timestamp_ms(), Some(now_ms));
    assert_ne!(sum_ok.get_nonce_digest(), 0);
    let sum_dup: ReplayGuardSummary =
        engine.evaluate_with_peer_at_ms(Some(peer_a), &mut ctx_ok, now_ms);
    assert_eq!(sum_dup.get_action(), ReplayGuardAction::RejectedReplay);
    assert_eq!(sum_dup.get_reason(), ReplayRejectReason::NonceReplayed);
    let sum_other_ip: ReplayGuardSummary =
        engine.evaluate_with_peer_at_ms(Some(peer_b), &mut ctx_ok, now_ms);
    assert_eq!(sum_other_ip.get_action(), ReplayGuardAction::Allowed);
    for idx in 0usize..128usize {
        let nonce_val: String = format!("{idx:016x}");
        let mut c: Context = make_ctx(
            Method::Post,
            "/pay",
            &[
                ("x-nonce", nonce_val.as_str()),
                ("x-timestamp", "1700000000"),
            ],
        );
        let _: ReplayGuardSummary =
            engine.evaluate_with_peer_at_ms(Some(peer_a), &mut c, now_ms + idx as u64);
    }
    assert!(engine.metrics().get_cache_evictions() > 0);
    assert!(engine.apply_response_headers(&mut ctx_ok));
    let mut empty_ctx: Context = make_ctx(Method::Post, "/pay", &[]);
    assert!(!engine.apply_response_headers(&mut empty_ctx));
    assert!(!disabled.apply_response_headers(&mut ctx_ok));
    engine.clear_replay_cache();
    let sum_after_clear: ReplayGuardSummary =
        engine.evaluate_with_peer_at_ms(Some(peer_a), &mut ctx_ok, now_ms);
    assert_eq!(sum_after_clear.get_action(), ReplayGuardAction::Allowed);
    engine.reset_metrics();
    assert_eq!(engine.metrics().get_total_requests(), 0);

    let header_scope_eng: ReplayGuardEngine = ReplayGuardEngine::compile(
        ReplayGuardConfig::default()
            .with_scope(ReplayScope::Header("X-Tenant".to_owned()))
            .with_monitor_only(true),
    )
    .unwrap();
    let mut ctx_t1: Context = make_ctx(
        Method::Post,
        "/t",
        &[
            ("x-nonce", "nonce-0123456789"),
            ("x-timestamp", "1700000000"),
            ("x-tenant", "alpha"),
        ],
    );
    assert_eq!(
        header_scope_eng
            .evaluate_with_peer_at_ms(None, &mut ctx_t1, now_ms)
            .get_action(),
        ReplayGuardAction::Allowed
    );
    let mon_dup: ReplayGuardSummary =
        header_scope_eng.evaluate_with_peer_at_ms(None, &mut ctx_t1, now_ms);
    assert_eq!(mon_dup.get_action(), ReplayGuardAction::MonitorViolation);
    assert!(mon_dup.get_monitor_only());
    let mut ctx_no_tenant: Context = make_ctx(
        Method::Post,
        "/t",
        &[
            ("x-nonce", "nonce-0123456789"),
            ("x-timestamp", "1700000000"),
        ],
    );
    assert_eq!(
        header_scope_eng
            .evaluate_with_peer_at_ms(None, &mut ctx_no_tenant, now_ms)
            .get_action(),
        ReplayGuardAction::Allowed
    );

    let none_scope_eng: ReplayGuardEngine = ReplayGuardEngine::compile(
        ReplayGuardConfig::from_preset(ReplayGuardPreset::WebhookAntiReplay),
    )
    .unwrap();
    let mut ctx_wh: Context = make_ctx(
        Method::Post,
        "/wh",
        &[("x-nonce", "wh-12345"), ("x-timestamp", "1700000000")],
    );
    assert_eq!(
        none_scope_eng
            .evaluate_with_peer_at_ms(None, &mut ctx_wh, now_ms)
            .get_action(),
        ReplayGuardAction::Allowed
    );

    let mut big_ctx: Context = make_ctx(Method::Post, "/big", &[]);
    for idx in 0usize..24usize {
        big_ctx.set_attribute(format!("k{idx}"), idx);
    }
    store_summary_reusing_slot(&mut big_ctx, sum_ok);
    let cloned_arc: ArcAnySendSync = find_attr_ref(big_ctx.get_attributes(), ATTR_MAP_KEY_SUMMARY)
        .unwrap()
        .clone();
    store_summary_reusing_slot(&mut big_ctx, sum_dup);
    drop(cloned_arc);
    store_summary_reusing_slot(&mut big_ctx, sum_ok);
    assert_eq!(
        ReplayGuardPlugin::get_summary(&big_ctx)
            .unwrap()
            .get_action(),
        ReplayGuardAction::Allowed
    );
    assert_eq!(take_pending_reject(&big_ctx), PENDING_REJECT_NONE);
    stage_pending_reject(&mut big_ctx, PENDING_REJECT_BAD_REQUEST);
    stage_pending_reject(&mut big_ctx, PENDING_REJECT_REPLAY);
    assert_eq!(take_pending_reject(&big_ctx), PENDING_REJECT_REPLAY);
    assert_eq!(take_pending_reject(&big_ctx), PENDING_REJECT_NONE);
}

#[test]
fn test_wire_responses_and_global_hooks_lifecycle() {
    let rt: Runtime = build_rt();
    rt.block_on(async {
        let (mut stream_pre, _client_pre): (Stream, TcpStream) = make_connected_pair().await;
        let mut ctx_pre: Context = make_ctx(Method::Post, "/pre", &[]);
        assert!(!ReplayGuardPlugin::is_initialized());
        assert!(ReplayGuardPlugin::engine().is_none());
        assert!(ReplayGuardPlugin::metrics().is_none());
        ReplayGuardPlugin::reset_metrics();
        assert_eq!(
            ReplayGuardRequestHook::try_handle_sync(&mut stream_pre, &mut ctx_pre),
            Some(Status::Continue)
        );
        let req_hook_pre: ReplayGuardRequestHook =
            ReplayGuardRequestHook::new(&mut stream_pre, &mut ctx_pre).await;
        assert_eq!(
            req_hook_pre.handle(&mut stream_pre, &mut ctx_pre).await,
            Status::Continue
        );
        assert_eq!(
            ReplayGuardResponseHook::try_handle_sync(&mut stream_pre, &mut ctx_pre),
            Some(Status::Continue)
        );
        let resp_hook_pre: ReplayGuardResponseHook =
            ReplayGuardResponseHook::new(&mut stream_pre, &mut ctx_pre).await;
        assert_eq!(
            resp_hook_pre.handle(&mut stream_pre, &mut ctx_pre).await,
            Status::Continue
        );

        let eng_no_diag: ReplayGuardEngine = ReplayGuardEngine::compile(
            ReplayGuardConfig::default().with_emit_diagnostic_header(false),
        )
        .unwrap();
        let eng_with_diag: ReplayGuardEngine = ReplayGuardEngine::compile(
            ReplayGuardConfig::default().with_emit_diagnostic_header(true),
        )
        .unwrap();

        let actions: [(ReplayGuardAction, &str); 3] = [
            (ReplayGuardAction::RejectedBadRequest, "400 Bad Request"),
            (ReplayGuardAction::RejectedTimestamp, "401 Unauthorized"),
            (ReplayGuardAction::RejectedReplay, "409 Conflict"),
        ];
        for (action, status_line) in actions.iter() {
            for is_head in [false, true] {
                let (mut s, mut c): (Stream, TcpStream) = make_connected_pair().await;
                let method: Method = if is_head { Method::Head } else { Method::Post };
                let mut ctx: Context = make_ctx(method, "/w", &[]);
                eng_with_diag
                    .send_reject_response(&mut s, &mut ctx, *action)
                    .await;
                drop(s);
                let mut buf: Vec<u8> = Vec::new();
                let _: usize = c.read_to_end(&mut buf).await.unwrap();
                let text: String = String::from_utf8_lossy(&buf).into_owned();
                assert!(text.starts_with(&format!("HTTP/1.1 {status_line}")));
                assert!(text.contains("x-replay-guard-action:"));
                if is_head {
                    assert!(text.ends_with("\r\n\r\n"));
                } else {
                    assert!(text.contains("\"status\":"));
                }
            }
            for emit_diag in [false, true] {
                let (mut s, _c): (Stream, TcpStream) = make_connected_pair().await;
                let mut ctx: Context = make_ctx(Method::Post, "/h2", &[]);
                ctx.get_mut_request().set_version(HttpVersion::Http2);
                let eng: &ReplayGuardEngine = if emit_diag {
                    &eng_with_diag
                } else {
                    &eng_no_diag
                };
                eng.send_reject_response(&mut s, &mut ctx, *action).await;
                assert!(ctx.get_response().get_status_code() >= 400);
            }
        }

        let installed: ReplayGuardEngine =
            ReplayGuardPlugin::init(ReplayGuardConfig::default().with_emit_diagnostic_header(true))
                .unwrap();
        assert!(ReplayGuardPlugin::is_initialized());
        assert!(ReplayGuardPlugin::engine().is_some());
        assert_eq!(
            ReplayGuardPlugin::init(ReplayGuardConfig::default()).unwrap_err(),
            ReplayGuardError::AlreadyInitialized
        );

        let now_sec: String = (current_unix_millis() / 1_000).to_string();
        let (mut s_ok, _c_ok): (Stream, TcpStream) = make_connected_pair().await;
        let mut ctx_ok: Context = make_ctx(
            Method::Post,
            "/live",
            &[
                ("x-nonce", "live-nonce-000001"),
                ("x-timestamp", now_sec.as_str()),
            ],
        );
        assert_eq!(
            ReplayGuardRequestHook::try_handle_sync(&mut s_ok, &mut ctx_ok),
            Some(Status::Continue)
        );
        assert_eq!(
            ReplayGuardResponseHook::try_handle_sync(&mut s_ok, &mut ctx_ok),
            Some(Status::Continue)
        );
        let resp_hook: ReplayGuardResponseHook =
            ReplayGuardResponseHook::new(&mut s_ok, &mut ctx_ok).await;
        assert_eq!(
            resp_hook.handle(&mut s_ok, &mut ctx_ok).await,
            Status::Continue
        );

        let (mut s_dup, mut c_dup): (Stream, TcpStream) = make_connected_pair().await;
        assert_eq!(
            ReplayGuardRequestHook::try_handle_sync(&mut s_dup, &mut ctx_ok),
            None
        );
        let hook_dup: ReplayGuardRequestHook =
            ReplayGuardRequestHook::new(&mut s_dup, &mut ctx_ok).await;
        assert_eq!(
            hook_dup.handle(&mut s_dup, &mut ctx_ok).await,
            Status::Reject
        );
        drop(s_dup);
        let mut dup_wire: Vec<u8> = Vec::new();
        let _: usize = c_dup.read_to_end(&mut dup_wire).await.unwrap();
        assert!(String::from_utf8_lossy(&dup_wire).starts_with("HTTP/1.1 409 Conflict"));

        let (mut s_400, mut c_400): (Stream, TcpStream) = make_connected_pair().await;
        let mut ctx_400: Context = make_ctx(Method::Post, "/live", &[]);
        assert_eq!(
            ReplayGuardRequestHook::try_handle_sync(&mut s_400, &mut ctx_400),
            None
        );
        let hook_400: ReplayGuardRequestHook =
            ReplayGuardRequestHook::new(&mut s_400, &mut ctx_400).await;
        assert_eq!(
            hook_400.handle(&mut s_400, &mut ctx_400).await,
            Status::Reject
        );
        drop(s_400);
        let mut w400: Vec<u8> = Vec::new();
        let _: usize = c_400.read_to_end(&mut w400).await.unwrap();
        assert!(String::from_utf8_lossy(&w400).starts_with("HTTP/1.1 400 Bad Request"));

        let (mut s_401, mut c_401): (Stream, TcpStream) = make_connected_pair().await;
        let mut ctx_401: Context = make_ctx(
            Method::Post,
            "/live",
            &[
                ("x-nonce", "live-nonce-000002"),
                ("x-timestamp", "1000000000"),
            ],
        );
        assert_eq!(
            ReplayGuardRequestHook::try_handle_sync(&mut s_401, &mut ctx_401),
            None
        );
        let hook_401: ReplayGuardRequestHook =
            ReplayGuardRequestHook::new(&mut s_401, &mut ctx_401).await;
        assert_eq!(
            hook_401.handle(&mut s_401, &mut ctx_401).await,
            Status::Reject
        );
        drop(s_401);
        let mut w401: Vec<u8> = Vec::new();
        let _: usize = c_401.read_to_end(&mut w401).await.unwrap();
        assert!(String::from_utf8_lossy(&w401).starts_with("HTTP/1.1 401 Unauthorized"));

        let (mut s_direct, _c_direct): (Stream, TcpStream) = make_connected_pair().await;
        let mut ctx_direct_ok: Context = make_ctx(Method::Get, "/live", &[]);
        let hook_direct_ok: ReplayGuardRequestHook =
            ReplayGuardRequestHook::new(&mut s_direct, &mut ctx_direct_ok).await;
        assert_eq!(
            hook_direct_ok
                .handle(&mut s_direct, &mut ctx_direct_ok)
                .await,
            Status::Continue
        );
        let mut ctx_direct_bad: Context = make_ctx(Method::Post, "/live", &[]);
        let hook_direct_bad: ReplayGuardRequestHook =
            ReplayGuardRequestHook::new(&mut s_direct, &mut ctx_direct_bad).await;
        assert_eq!(
            hook_direct_bad
                .handle(&mut s_direct, &mut ctx_direct_bad)
                .await,
            Status::Reject
        );

        let snap: ReplayGuardMetricsSnapshot = ReplayGuardPlugin::metrics().unwrap();
        assert!(snap.get_total_requests() >= 5);
        assert!(snap.get_allowed() >= 1);
        assert!(snap.get_rejected_bad_request() >= 1);
        assert!(snap.get_rejected_timestamp() >= 1);
        assert!(snap.get_rejected_replay() >= 1);
        assert!(snap.get_diagnostic_headers_emitted() >= 1);
        ReplayGuardPlugin::reset_metrics();
        assert_eq!(installed.metrics().get_total_requests(), 0);
        let handle_thread: thread::JoinHandle<ReplayGuardSummary> = thread::spawn(move || {
            let mut c: Context = make_ctx(Method::Get, "/bg", &[]);
            installed.evaluate_with_peer_at_ms(None, &mut c, 1_700_000_000_000)
        });
        assert_eq!(
            handle_thread.join().unwrap().get_action(),
            ReplayGuardAction::Bypassed
        );
    });
}

#[test]
fn test_replay_guard_wave20_full_branch_coverage() {
    assert!(!matches_segment_prefix(b"/a", b"x"));
    assert!(!matches_segment_prefix(b"/xyz", b"/api"));
    assert_eq!(trim_ascii_fast("abc "), "abc");
    assert_eq!(trim_ascii_fast("\tabc "), "abc");
    let ctx_other_hdr: Context = make_ctx(Method::Post, "/p", &[("x-unrelated", "1")]);
    let s_unrel: ScannedReplayHeaders<'_> = scan_replay_headers(
        ctx_other_hdr.get_request().get_headers(),
        "x-nonce",
        "x-timestamp",
        None,
    );
    assert!(s_unrel.nonce.is_none());
    let ctx_3_noscope: Context = make_ctx(
        Method::Post,
        "/p",
        &[("x-nonce", "n"), ("x-timestamp", "1"), ("x-extra", "e")],
    );
    let s_3_no: ScannedReplayHeaders<'_> = scan_replay_headers(
        ctx_3_noscope.get_request().get_headers(),
        "x-nonce",
        "x-timestamp",
        None,
    );
    assert_eq!(s_3_no.nonce, Some("n"));
    assert!(s_3_no.scope_header.is_none());
    let mut small_ctx: Context = make_ctx(Method::Post, "/p", &[]);
    small_ctx.set_attribute("other", 1u8);
    assert!(find_attr_slot_mut(small_ctx.get_mut_attributes(), ATTR_MAP_KEY_SUMMARY).is_none());
    let _: Option<ArcAnySendSync> = small_ctx
        .get_mut_attributes()
        .insert(ATTR_MAP_KEY_SUMMARY.to_owned(), Arc::new(1u8));
    store_summary_reusing_slot(&mut small_ctx, ReplayGuardSummary::default());
    let _: Option<ArcAnySendSync> = small_ctx
        .get_mut_attributes()
        .insert(ATTR_MAP_KEY_PENDING_REJECT.to_owned(), Arc::new(1u8));
    assert_eq!(take_pending_reject(&small_ctx), PENDING_REJECT_NONE);
    stage_pending_reject(&mut small_ctx, PENDING_REJECT_TIMESTAMP);
    assert_eq!(take_pending_reject(&small_ctx), PENDING_REJECT_TIMESTAMP);
    let shard: ReplayShard = ReplayShard::new(4);
    assert_eq!(shard.check_and_insert(101, 1_000, 100, 4), (false, false));
    assert_eq!(shard.check_and_insert(102, 1_010, 100, 4), (false, false));
    assert_eq!(shard.check_and_insert(103, 2_000, 100, 4), (false, false));
    let eng_ex: ReplayGuardEngine = ReplayGuardEngine::compile(
        ReplayGuardConfig::default()
            .with_excluded_path("/health")
            .with_excluded_prefix("/public"),
    )
    .unwrap();
    assert!(!eng_ex.inner.is_path_excluded("/a"));
    assert!(
        !eng_ex
            .inner
            .is_path_excluded("/very-long-non-matching-path")
    );
    assert!(!eng_ex.inner.is_path_excluded("/zzzzzz"));
    assert!(!eng_ex.inner.is_path_excluded("/hxxxxx"));
    assert!(!eng_ex.inner.is_path_excluded("/p"));
    assert!(!eng_ex.inner.is_path_excluded("/publicx"));
    assert!(!eng_ex.inner.is_path_excluded("/other/path"));
    let mut big_req: Request = Request::default();
    for i in 0..24usize {
        let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
        dq.push_back("v".to_owned());
        big_req.get_mut_headers().insert(format!("x-h-{i}"), dq);
    }
    let mut dq_n: VecDeque<String> = VecDeque::with_capacity(1);
    dq_n.push_back("n1".to_owned());
    big_req.get_mut_headers().insert("x-nonce".to_owned(), dq_n);
    let mut dq_t: VecDeque<String> = VecDeque::with_capacity(1);
    dq_t.push_back("100".to_owned());
    big_req
        .get_mut_headers()
        .insert("x-timestamp".to_owned(), dq_t);
    let mut dq_s: VecDeque<String> = VecDeque::with_capacity(1);
    dq_s.push_back("s1".to_owned());
    big_req.get_mut_headers().insert("x-scope".to_owned(), dq_s);
    let sc_big: ScannedReplayHeaders<'_> = scan_replay_headers(
        big_req.get_headers(),
        "x-nonce",
        "x-timestamp",
        Some("x-scope"),
    );
    assert_eq!(sc_big.nonce, Some("n1"));
    assert_eq!(sc_big.timestamp, Some("100"));
    assert_eq!(sc_big.scope_header, Some("s1"));
    let sc_big_no: ScannedReplayHeaders<'_> =
        scan_replay_headers(big_req.get_headers(), "x-nonce", "x-timestamp", None);
    assert!(sc_big_no.scope_header.is_none());
    let mut sm_req: Request = Request::default();
    sm_req
        .get_mut_headers()
        .insert("x-other".to_owned(), VecDeque::from(["1".to_owned()]));
    let sc_sm: ScannedReplayHeaders<'_> = scan_replay_headers(
        sm_req.get_headers(),
        "x-nonce",
        "x-timestamp",
        Some("x-scope"),
    );
    assert!(sc_sm.scope_header.is_none());
    let shard_big: ReplayShard = ReplayShard::new(20);
    for i in 1u64..=12u64 {
        let h: u64 = (i << 7) | 1;
        assert_eq!(
            shard_big.check_and_insert(h, 1_000 + i, 500, 20),
            (false, false)
        );
    }
    assert_eq!(
        shard_big.check_and_insert((1u64 << 7) | 3, 1_005, 500, 20),
        (false, false)
    );
    assert_eq!(
        shard_big.check_and_insert((2u64 << 7) | 5, 1_020, 100, 20),
        (false, false)
    );
    for i in 13u64..=24u64 {
        let h: u64 = (i << 7) | 1;
        let _: (bool, bool) = shard_big.check_and_insert(h, 1_025 + i, 500, 20);
    }
    let _: (bool, bool) = shard_big.check_and_insert((1u64 << 7) | 7, 1_600, 500, 20);
    let shard_coll: ReplayShard = ReplayShard::new(8);
    for i in 0u64..4u64 {
        let h: u64 = ((i * 16) << 7) | 1;
        assert_eq!(
            shard_coll.check_and_insert(h, 1_000 + i, 10, 8),
            (false, false)
        );
    }
    assert_eq!(
        shard_coll.check_and_insert((64u64 << 7) | 1, 1_020, 100, 8),
        (false, false)
    );
    let shard_mono1: ReplayShard = ReplayShard::new(2);
    assert_eq!(
        shard_mono1.check_and_insert(10, 1_000, 500, 2),
        (false, false)
    );
    assert_eq!(
        shard_mono1.check_and_insert(20, 1_010, 500, 2),
        (false, false)
    );
    assert_eq!(
        shard_mono1.check_and_insert(30, 1_005, 500, 2),
        (false, true)
    );
    let shard_mono2: ReplayShard = ReplayShard::new(2);
    assert_eq!(
        shard_mono2.check_and_insert(10, 1_000, 500, 2),
        (false, false)
    );
    assert_eq!(
        shard_mono2.check_and_insert(20, 1_010, 500, 2),
        (false, false)
    );
    assert_eq!(
        shard_mono2.check_and_insert(30, 1_020, 200, 2),
        (false, true)
    );
}
