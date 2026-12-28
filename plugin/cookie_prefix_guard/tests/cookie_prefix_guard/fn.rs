use super::*;

struct MockTransport {
    addr: SocketAddr,
    written: Arc<Mutex<Vec<u8>>>,
}

impl MockTransport {
    fn new() -> (Self, Arc<Mutex<Vec<u8>>>) {
        let written: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let transport: Self = Self {
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
            written: Arc::clone(&written),
        };
        (transport, written)
    }
}

impl fmt::Debug for MockTransport {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str("MockTransport")
    }
}

impl Transport for MockTransport {
    fn peer_addr(&self) -> Result<SocketAddr, io::Error> {
        Ok(self.addr)
    }

    fn local_addr(&self) -> Result<SocketAddr, io::Error> {
        Ok(self.addr)
    }
}

impl AsyncRead for MockTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut task::Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MockTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Ok(mut guard) = self.written.lock() {
            guard.extend_from_slice(buf);
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn make_mock_stream() -> (Stream, Arc<Mutex<Vec<u8>>>) {
    let (transport, written): (MockTransport, Arc<Mutex<Vec<u8>>>) = MockTransport::new();
    (
        Stream::from_transport(transport, RequestConfig::default(), false),
        written,
    )
}

fn make_ctx(path: &str, version: HttpVersion) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path(path.to_owned());
    ctx.get_mut_request().set_version(version);
    ctx
}

fn set_req_hdr(ctx: &mut Context, key: &str, val: &str) {
    let mut deque: VecDeque<String> = VecDeque::new();
    deque.push_back(val.to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(key.to_owned(), deque);
}

fn push_req_hdr(ctx: &mut Context, key: &str, val: &str) {
    ctx.get_mut_request()
        .get_mut_headers()
        .entry(key.to_owned())
        .or_default()
        .push_back(val.to_owned());
}

fn add_resp_hdr(ctx: &mut Context, key: &str, val: &str) {
    ctx.get_mut_response()
        .get_mut_headers()
        .entry(key.to_owned())
        .or_default()
        .push_back(val.to_owned());
}

fn get_resp_set_cookies(ctx: &Context, key: &str) -> Vec<String> {
    ctx.get_response()
        .get_headers()
        .get(key)
        .map(|vals: &VecDeque<String>| vals.iter().cloned().collect())
        .unwrap_or_default()
}

#[test]
fn simd_cookie_delim_and_ctl_scanner_full_coverage() {
    assert_eq!(scan_cookie_delim_or_ctl(b""), None);
    assert_eq!(scan_cookie_delim_or_ctl(b"abcdef"), None);
    assert_eq!(scan_cookie_delim_or_ctl(b"abc=def"), Some((3, b'=')));
    assert_eq!(scan_cookie_delim_or_ctl(b"abc;def"), Some((3, b';')));
    assert_eq!(scan_cookie_delim_or_ctl(b"abc\x01def"), Some((3, 0x01)));
    assert_eq!(scan_cookie_delim_or_ctl(b"abc\x7fdef"), Some((3, 0x7f)));
    assert_eq!(scan_cookie_delim_or_ctl(b"abc\tdef"), None);
    assert_eq!(
        scan_cookie_delim_or_ctl(b"0123456789abcdef0123456789abcdef"),
        None
    );
    assert_eq!(
        scan_cookie_delim_or_ctl(b"0123456789abcde=0123456789abcdef"),
        Some((15, b'='))
    );
    assert_eq!(
        scan_cookie_delim_or_ctl(b"0123456789abcdef;tail"),
        Some((16, b';'))
    );
    assert_eq!(
        scan_cookie_delim_or_ctl(b"0123456789abcde\x00tail"),
        Some((15, 0x00))
    );
    assert_eq!(
        scan_cookie_delim_or_ctl(b"0123456789abcde\x7ftail"),
        Some((15, 0x7f))
    );
    assert_eq!(
        scan_cookie_delim_or_ctl(b"01234567\t9abcdef0123456789abcdef"),
        None
    );
    let non_ascii_clean: Vec<u8> = b"0123456789abcdef\xc3\xa9tail".to_vec();
    assert_eq!(scan_cookie_delim_or_ctl(&non_ascii_clean), None);
    assert!(is_cookie_ctl_byte(0x00));
    assert!(is_cookie_ctl_byte(0x1f));
    assert!(is_cookie_ctl_byte(0x7f));
    assert!(!is_cookie_ctl_byte(b'\t'));
    assert!(!is_cookie_ctl_byte(b' '));
    assert!(!is_cookie_ctl_byte(b'A'));
}

#[test]
fn frozen_wire_frames_and_helpers_coverage() {
    let insecure_wire: &str = from_utf8(WIRE_400_INSECURE_PREFIX).unwrap();
    let malformed_wire: &str = from_utf8(WIRE_400_MALFORMED_COOKIE).unwrap();
    let insecure_len_hdr: String =
        format!("content-length: {}\r\n", REJECT_400_INSECURE_BODY.len());
    let malformed_len_hdr: String =
        format!("content-length: {}\r\n", REJECT_400_MALFORMED_BODY.len());
    assert!(insecure_wire.contains(&insecure_len_hdr));
    assert!(malformed_wire.contains(&malformed_len_hdr));
    assert_eq!(trim_ows(b" \t foo \t "), b"foo");
    assert_eq!(trim_ows(b"   \t"), b"");
    assert_eq!(
        classify_cookie_prefix(b"__Host-sid"),
        CookiePrefixKind::Host
    );
    assert_eq!(
        classify_cookie_prefix(b"__host-sid"),
        CookiePrefixKind::Host
    );
    assert_eq!(
        classify_cookie_prefix(b"__Secure-tok"),
        CookiePrefixKind::Secure
    );
    assert_eq!(
        classify_cookie_prefix(b"__SECURE-tok"),
        CookiePrefixKind::Secure
    );
    assert_eq!(classify_cookie_prefix(b"__Other-x"), CookiePrefixKind::None);
    assert_eq!(classify_cookie_prefix(b"_session"), CookiePrefixKind::None);
    assert_eq!(classify_cookie_prefix(b"__Abcde"), CookiePrefixKind::None);
    assert_eq!(classify_cookie_prefix(b"session"), CookiePrefixKind::None);
    assert!(!is_valid_cookie_name(b""));
    assert!(!is_valid_cookie_name(b"bad name"));
    assert!(is_valid_cookie_name(b"__Host-session_1.2"));
}

#[test]
fn path_rules_validation_and_segment_matching() {
    assert!(normalize_path_pattern("").is_err());
    assert!(normalize_path_pattern("api/v1").is_err());
    assert!(normalize_path_pattern("/api bad").is_err());
    assert!(normalize_path_pattern("/api?x=1").is_err());
    assert!(normalize_path_pattern("/api#frag").is_err());
    assert!(normalize_path_pattern("/api\x7f").is_err());
    assert_eq!(&*normalize_path_pattern("/").unwrap(), "/");
    assert_eq!(&*normalize_path_pattern("///").unwrap(), "/");
    assert_eq!(&*normalize_path_pattern("/api/v1/").unwrap(), "/api/v1");
    assert!(matches_segment_prefix("/anything", "/"));
    assert!(matches_segment_prefix("/api", "/api"));
    assert!(matches_segment_prefix("/api/v1", "/api"));
    assert!(!matches_segment_prefix("/apiv1", "/api"));
    assert!(!matches_segment_prefix("/other", "/api"));
    let bad_cfg: CookiePrefixGuardConfig = CookiePrefixGuardConfig::default().with_path_rule(
        CookiePrefixPathRule::exact("no-slash", CookiePrefixPathAction::Bypass),
    );
    let err: CookiePrefixError = CookiePrefixGuardEngine::compile(bad_cfg).unwrap_err();
    assert!(err.to_string().contains("no-slash"));
    assert!(
        CookiePrefixError::AlreadyInitialized
            .to_string()
            .contains("already initialized")
    );
    let cfg: CookiePrefixGuardConfig = CookiePrefixGuardConfig::default()
        .with_path_rule(CookiePrefixPathRule::prefix(
            "/api",
            CookiePrefixPathAction::AuditOnly,
        ))
        .with_path_rule(CookiePrefixPathRule::prefix(
            "/api/admin",
            CookiePrefixPathAction::Enforce,
        ))
        .with_path_rule(CookiePrefixPathRule::exact(
            "/api/admin/health",
            CookiePrefixPathAction::Bypass,
        ));
    let engine: CookiePrefixGuardEngine = CookiePrefixGuardEngine::compile(cfg).unwrap();
    let dbg: String = format!("{engine:?}");
    assert!(dbg.contains("CookiePrefixGuardEngine"));
    assert_eq!(
        engine.resolve_path_action("/api/admin/health/"),
        CookiePrefixPathAction::Bypass
    );
    assert_eq!(
        engine.resolve_path_action("/api/admin/users"),
        CookiePrefixPathAction::Enforce
    );
    assert_eq!(
        engine.resolve_path_action("/api/items"),
        CookiePrefixPathAction::AuditOnly
    );
    assert_eq!(
        engine.resolve_path_action("/other"),
        CookiePrefixPathAction::Enforce
    );
    assert_eq!(
        engine.resolve_path_action("/"),
        CookiePrefixPathAction::Enforce
    );
    assert_eq!(
        engine.resolve_path_action("///"),
        CookiePrefixPathAction::Enforce
    );
}

#[test]
fn secure_transport_detection_all_sources() {
    let mut ctx: Context = make_ctx("/", HttpVersion::Http1_1);
    assert!(!scan_secure_and_cookie(&ctx, false, false).0);
    assert!(scan_secure_and_cookie(&ctx, true, false).0);
    assert!(!scan_secure_and_cookie(&ctx, false, true).0);
    let h3_ctx: Context = make_ctx("/", HttpVersion::Http3);
    assert!(scan_secure_and_cookie(&h3_ctx, false, false).0);
    set_req_hdr(&mut ctx, X_FORWARDED_PROTO_HEADER, "http");
    assert!(!scan_secure_and_cookie(&ctx, false, true).0);
    set_req_hdr(&mut ctx, X_FORWARDED_PROTO_HEADER, "https, http");
    assert!(scan_secure_and_cookie(&ctx, false, true).0);
    let mut fwd_ctx: Context = make_ctx("/", HttpVersion::Http1_1);
    set_req_hdr(
        &mut fwd_ctx,
        FORWARDED_HEADER,
        "for=192.0.2.1;proto=http, for=198.51.100.1;proto=\"https\"",
    );
    assert!(scan_secure_and_cookie(&fwd_ctx, false, true).0);
    let mut fwd_http: Context = make_ctx("/", HttpVersion::Http1_1);
    set_req_hdr(
        &mut fwd_http,
        FORWARDED_HEADER,
        "by=1;for=192.0.2.1;host=ex;proto=http",
    );
    assert!(!scan_secure_and_cookie(&fwd_http, false, true).0);
}

#[test]
fn inbound_cookie_blocking_stripping_auditing_and_overflow() {
    let strict: CookiePrefixGuardEngine = CookiePrefixGuardEngine::compile(
        CookiePrefixGuardConfig::from_preset(CookiePrefixPreset::StrictRfc6265bis),
    )
    .unwrap();
    let mut clean_ctx: Context = make_ctx("/app", HttpVersion::Http1_1);
    assert_eq!(strict.apply_request(&mut clean_ctx), Status::Continue);
    assert_eq!(
        CookiePrefixGuardPlugin::get_state(&clean_ctx)
            .unwrap()
            .get_host_prefix_cookies_seen(),
        0
    );
    let mut reuse_ctx: Context = make_ctx("/app", HttpVersion::Http1_1);
    assert_eq!(strict.apply_request(&mut reuse_ctx), Status::Continue);
    set_req_hdr(&mut reuse_ctx, COOKIE_HEADER, "theme=dark; lang=en");
    assert_eq!(strict.apply_request(&mut reuse_ctx), Status::Continue);
    let mut https_ctx: Context = make_ctx("/app", HttpVersion::Http1_1);
    set_req_hdr(&mut https_ctx, X_FORWARDED_PROTO_HEADER, "https");
    set_req_hdr(
        &mut https_ctx,
        COOKIE_HEADER,
        "__Host-sid=abc; __Secure-tok=xyz; normal=1",
    );
    assert_eq!(strict.apply_request(&mut https_ctx), Status::Continue);
    let st_https: CookiePrefixState = CookiePrefixGuardPlugin::get_state(&https_ctx).unwrap();
    assert!(st_https.get_is_secure_transport());
    assert_eq!(st_https.get_host_prefix_cookies_seen(), 1);
    assert_eq!(st_https.get_secure_prefix_cookies_seen(), 1);
    assert_eq!(st_https.get_insecure_prefix_violations(), 0);
    let mut h1_bad_prefix: Context = make_ctx("/app", HttpVersion::Http1_1);
    set_req_hdr(&mut h1_bad_prefix, COOKIE_HEADER, "__Host-sid=spoof");
    assert_eq!(strict.apply_request(&mut h1_bad_prefix), Status::Reject);
    assert_eq!(h1_bad_prefix.get_response().get_status_code(), 400);
    assert_eq!(
        h1_bad_prefix.get_response().get_body().as_slice(),
        REJECT_400_INSECURE_BODY
    );
    let mut h10_bad_malf: Context = make_ctx("/app", HttpVersion::Http1_0);
    set_req_hdr(&mut h10_bad_malf, COOKIE_HEADER, "bad\x01cookie=1");
    assert_eq!(strict.apply_request(&mut h10_bad_malf), Status::Reject);
    assert_eq!(
        h10_bad_malf.get_response().get_body().as_slice(),
        REJECT_400_MALFORMED_BODY
    );
    let mut h2_bad_prefix: Context = make_ctx("/app", HttpVersion::Http2);
    set_req_hdr(&mut h2_bad_prefix, COOKIE_HEADER, "__Secure-tok=spoof");
    assert_eq!(strict.apply_request(&mut h2_bad_prefix), Status::Reject);
    assert_eq!(h2_bad_prefix.get_response().get_status_code(), 400);
    let mut head_bad_malf: Context = make_ctx("/app", HttpVersion::Http1_1);
    head_bad_malf.get_mut_request().set_method(Method::Head);
    set_req_hdr(&mut head_bad_malf, COOKIE_HEADER, "noequals");
    assert_eq!(strict.apply_request(&mut head_bad_malf), Status::Reject);
    assert!(head_bad_malf.get_response().get_body().is_empty());
    let mut bad_name_ctx: Context = make_ctx("/app", HttpVersion::Http2);
    set_req_hdr(&mut bad_name_ctx, COOKIE_HEADER, " =emptyname; bad name=1");
    assert_eq!(strict.apply_request(&mut bad_name_ctx), Status::Reject);
    let m: CookiePrefixGuardMetricsSnapshot = strict.metrics();
    assert_eq!(m.get_insecure_prefix_blocked(), 2);
    assert_eq!(m.get_malformed_blocked(), 3);
    let stripper: CookiePrefixGuardEngine = CookiePrefixGuardEngine::compile(
        CookiePrefixGuardConfig::from_preset(CookiePrefixPreset::AutoHardenAll),
    )
    .unwrap();
    let mut strip_ctx: Context = make_ctx("/app", HttpVersion::Http1_1);
    push_req_hdr(
        &mut strip_ctx,
        COOKIE_HEADER,
        "a=1; __Host-x=2; __Secure-y=3; ; badpair; bad name=4; ctl\x02=5; b=6=7; tail=",
    );
    push_req_hdr(&mut strip_ctx, COOKIE_HEADER, "clean=ok");
    assert_eq!(stripper.apply_request(&mut strip_ctx), Status::Continue);
    let remaining: Vec<String> = strip_ctx
        .get_request()
        .get_headers()
        .get(COOKIE_HEADER)
        .unwrap()
        .iter()
        .cloned()
        .collect();
    assert_eq!(
        remaining,
        vec!["a=1; b=6=7; tail=".to_owned(), "clean=ok".to_owned()]
    );
    let mut big_first_ctx: Context = make_ctx("/app", HttpVersion::Http1_1);
    let huge_first_cookie: String = format!(
        "big={}; __Host-drop=1",
        "z".repeat(COOKIE_STRIP_STACK_CAP + 16)
    );
    set_req_hdr(&mut big_first_ctx, COOKIE_HEADER, &huge_first_cookie);
    assert_eq!(stripper.apply_request(&mut big_first_ctx), Status::Continue);
    assert!(
        big_first_ctx
            .get_request()
            .get_headers()
            .get(COOKIE_HEADER)
            .unwrap()
            .front()
            .unwrap()
            .starts_with("big=")
    );
    let mut all_dropped_ctx: Context = make_ctx("/app", HttpVersion::Http1_1);
    set_req_hdr(&mut all_dropped_ctx, COOKIE_HEADER, "__Host-only=1");
    assert_eq!(
        stripper.apply_request(&mut all_dropped_ctx),
        Status::Continue
    );
    assert!(
        !all_dropped_ctx
            .get_request()
            .get_headers()
            .contains_key(COOKIE_HEADER)
    );
    let mut big_cookie: String = String::new();
    for idx in 0..40usize {
        big_cookie.push_str(&format!("k{idx}=vvvvvvvvvvvvvvvvvv; "));
    }
    big_cookie.push_str("__Host-drop=1");
    let mut overflow_ctx: Context = make_ctx("/app", HttpVersion::Http1_1);
    set_req_hdr(&mut overflow_ctx, COOKIE_HEADER, &big_cookie);
    assert_eq!(stripper.apply_request(&mut overflow_ctx), Status::Continue);
    let rebuilt_big: &str = overflow_ctx
        .get_request()
        .get_headers()
        .get(COOKIE_HEADER)
        .unwrap()
        .front()
        .unwrap();
    assert!(rebuilt_big.len() > COOKIE_STRIP_STACK_CAP);
    assert!(!rebuilt_big.contains("__Host-drop"));
    let sm: CookiePrefixGuardMetricsSnapshot = stripper.metrics();
    assert_eq!(sm.get_insecure_prefix_stripped(), 4);
    assert_eq!(sm.get_malformed_stripped(), 1);
    let auditor: CookiePrefixGuardEngine = CookiePrefixGuardEngine::compile(
        CookiePrefixGuardConfig::from_preset(CookiePrefixPreset::AuditOnly),
    )
    .unwrap();
    let mut audit_ctx: Context = make_ctx("/app", HttpVersion::Http1_1);
    set_req_hdr(
        &mut audit_ctx,
        COOKIE_HEADER,
        "__Host-a=1; __Secure-b=2; noeq; bad\x01=3; bad name=4",
    );
    assert_eq!(auditor.apply_request(&mut audit_ctx), Status::Continue);
    let am: CookiePrefixGuardMetricsSnapshot = auditor.metrics();
    assert_eq!(am.get_insecure_prefix_audited(), 1);
    assert_eq!(am.get_malformed_audited(), 1);
    let disabled_malf: CookiePrefixGuardEngine = CookiePrefixGuardEngine::compile(
        CookiePrefixGuardConfig::from_preset(CookiePrefixPreset::StrictRfc6265bis)
            .with_malformed_cookie_action(MalformedCookieAction::Disabled)
            .with_inbound_prefix_action(InboundPrefixAction::Disabled),
    )
    .unwrap();
    let mut dis_ctx: Context = make_ctx("/app", HttpVersion::Http1_1);
    set_req_hdr(&mut dis_ctx, COOKIE_HEADER, "bad\x01; __Host-a=1");
    assert_eq!(disabled_malf.apply_request(&mut dis_ctx), Status::Continue);
    assert_eq!(disabled_malf.metrics().get_requests_bypassed(), 1);
    let only_prefix_on: CookiePrefixGuardEngine = CookiePrefixGuardEngine::compile(
        CookiePrefixGuardConfig::from_preset(CookiePrefixPreset::StrictRfc6265bis)
            .with_malformed_cookie_action(MalformedCookieAction::Disabled)
            .with_inbound_prefix_action(InboundPrefixAction::AuditOnly)
            .with_trust_forwarded_proto(false)
            .with_assume_secure_transport(false),
    )
    .unwrap();
    let mut malf_ignored_ctx: Context = make_ctx("/app", HttpVersion::Http1_1);
    set_req_hdr(
        &mut malf_ignored_ctx,
        COOKIE_HEADER,
        "noeq; bad name=1; ctl\x01=2; __Host-a=1",
    );
    assert_eq!(
        only_prefix_on.apply_request(&mut malf_ignored_ctx),
        Status::Continue
    );
    assert_eq!(only_prefix_on.metrics().get_insecure_prefix_audited(), 1);
    let only_malf_on: CookiePrefixGuardEngine = CookiePrefixGuardEngine::compile(
        CookiePrefixGuardConfig::from_preset(CookiePrefixPreset::StrictRfc6265bis)
            .with_inbound_prefix_action(InboundPrefixAction::Disabled)
            .with_malformed_cookie_action(MalformedCookieAction::AuditOnly),
    )
    .unwrap();
    let mut pref_ignored_ctx: Context = make_ctx("/app", HttpVersion::Http1_1);
    set_req_hdr(
        &mut pref_ignored_ctx,
        COOKIE_HEADER,
        "__Host-a=1; __Secure-b=2",
    );
    assert_eq!(
        only_malf_on.apply_request(&mut pref_ignored_ctx),
        Status::Continue
    );
    assert_eq!(only_malf_on.metrics().get_host_prefix_seen(), 1);
    assert_eq!(only_malf_on.metrics().get_secure_prefix_seen(), 1);
    assert_eq!(only_malf_on.metrics().get_insecure_prefix_audited(), 0);
}

#[test]
fn outbound_set_cookie_enforcement_hardening_and_fast_paths() {
    let strict: CookiePrefixGuardEngine = CookiePrefixGuardEngine::compile(
        CookiePrefixGuardConfig::from_preset(CookiePrefixPreset::StrictRfc6265bis),
    )
    .unwrap();
    let mut empty_resp: Context = make_ctx("/ok", HttpVersion::Http1_1);
    assert_eq!(strict.apply_response(&mut empty_resp), 0);
    let mut no_sc_resp: Context = make_ctx("/ok", HttpVersion::Http1_1);
    add_resp_hdr(&mut no_sc_resp, "content-type", "text/plain");
    assert_eq!(strict.apply_response(&mut no_sc_resp), 0);
    assert_eq!(strict.metrics().get_responses_no_set_cookie_fast(), 2);
    let mut mixed_resp: Context = make_ctx("/ok", HttpVersion::Http1_1);
    add_resp_hdr(
        &mut mixed_resp,
        "Set-Cookie",
        "__Host-good=1; Secure; Path=/",
    );
    add_resp_hdr(
        &mut mixed_resp,
        "Set-Cookie",
        "__Host-bad=2; Path=/app; Domain=ex.com",
    );
    add_resp_hdr(&mut mixed_resp, "Set-Cookie", "__Secure-good=3; Secure");
    add_resp_hdr(&mut mixed_resp, "Set-Cookie", "__Secure-bad=4; HttpOnly");
    add_resp_hdr(&mut mixed_resp, "Set-Cookie", "plain=5");
    add_resp_hdr(&mut mixed_resp, "Set-Cookie", "flagonly");
    assert_eq!(strict.apply_response(&mut mixed_resp), 2);
    let kept: Vec<String> = get_resp_set_cookies(&mixed_resp, "Set-Cookie");
    assert_eq!(kept.len(), 4);
    assert_eq!(strict.metrics().get_set_cookie_rejected_stripped(), 2);
    assert_eq!(strict.metrics().get_set_cookie_compliant(), 4);
    let mut all_drop_resp: Context = make_ctx("/ok", HttpVersion::Http1_1);
    add_resp_hdr(&mut all_drop_resp, SET_COOKIE_HEADER, "__Host-bad=1");
    assert_eq!(strict.apply_response(&mut all_drop_resp), 1);
    assert!(
        !all_drop_resp
            .get_response()
            .get_headers()
            .contains_key(SET_COOKIE_HEADER)
    );
    let hardener: CookiePrefixGuardEngine = CookiePrefixGuardEngine::compile(
        CookiePrefixGuardConfig::from_preset(CookiePrefixPreset::AutoHardenAll),
    )
    .unwrap();
    let mut h_resp: Context = make_ctx("/ok", HttpVersion::Http1_1);
    add_resp_hdr(
        &mut h_resp,
        SET_COOKIE_HEADER,
        "__Host-sid=abc; Domain=example.com; Path=/sub; Path=/other; ; Max-Age=60",
    );
    add_resp_hdr(&mut h_resp, SET_COOKIE_HEADER, "__Host-nopath=xyz");
    add_resp_hdr(&mut h_resp, SET_COOKIE_HEADER, "__Secure-tok=123");
    add_resp_hdr(
        &mut h_resp,
        SET_COOKIE_HEADER,
        "already=ok; Secure; HttpOnly; SameSite=Strict",
    );
    add_resp_hdr(&mut h_resp, SET_COOKIE_HEADER, "cross=1; SameSite=None");
    add_resp_hdr(
        &mut h_resp,
        SET_COOKIE_HEADER,
        "__Host-domonly=1; Secure; Path=/; Domain=ex.com; Partitioned",
    );
    add_resp_hdr(
        &mut h_resp,
        SET_COOKIE_HEADER,
        "__Host-duppath=1; Secure; Path=/; Path=/bad; SameSite",
    );
    assert_eq!(hardener.apply_response(&mut h_resp), 6);
    let hardened: Vec<String> = get_resp_set_cookies(&h_resp, SET_COOKIE_HEADER);
    assert_eq!(
        hardened[0],
        "__Host-sid=abc; Path=/; Max-Age=60; Secure; HttpOnly; SameSite=Lax"
    );
    assert_eq!(
        hardened[1],
        "__Host-nopath=xyz; Path=/; Secure; HttpOnly; SameSite=Lax"
    );
    assert_eq!(
        hardened[2],
        "__Secure-tok=123; Secure; HttpOnly; SameSite=Lax"
    );
    assert_eq!(hardened[3], "already=ok; Secure; HttpOnly; SameSite=Strict");
    assert_eq!(hardened[4], "cross=1; SameSite=None; Secure; HttpOnly");
    assert_eq!(
        hardened[5],
        "__Host-domonly=1; Secure; Path=/; Partitioned; HttpOnly; SameSite=Lax"
    );
    assert_eq!(
        hardened[6],
        "__Host-duppath=1; Secure; Path=/; SameSite; HttpOnly"
    );
    let hm: CookiePrefixGuardMetricsSnapshot = hardener.metrics();
    assert_eq!(hm.get_set_cookie_auto_hardened(), 6);
    assert_eq!(hm.get_set_cookie_domain_stripped(), 2);
    assert_eq!(hm.get_set_cookie_path_fixed(), 3);
    assert_eq!(hm.get_set_cookie_secure_added(), 4);
    assert_eq!(hm.get_set_cookie_http_only_added(), 6);
    assert_eq!(hm.get_set_cookie_same_site_added(), 4);
    let strict_ss: CookiePrefixGuardEngine = CookiePrefixGuardEngine::compile(
        CookiePrefixGuardConfig::default()
            .with_response_prefix_mode(ResponsePrefixMode::AutoHarden)
            .with_default_same_site(Some(CookieSameSite::Strict)),
    )
    .unwrap();
    let mut ss_resp: Context = make_ctx("/ok", HttpVersion::Http1_1);
    add_resp_hdr(&mut ss_resp, SET_COOKIE_HEADER, "a=1");
    assert_eq!(strict_ss.apply_response(&mut ss_resp), 1);
    assert_eq!(
        get_resp_set_cookies(&ss_resp, SET_COOKIE_HEADER)[0],
        "a=1; SameSite=Strict"
    );
    let none_ss: CookiePrefixGuardEngine = CookiePrefixGuardEngine::compile(
        CookiePrefixGuardConfig::default()
            .with_response_prefix_mode(ResponsePrefixMode::Disabled)
            .with_enforce_http_only(false)
            .with_enforce_secure(false)
            .with_default_same_site(Some(CookieSameSite::None)),
    )
    .unwrap();
    let mut none_resp: Context = make_ctx("/ok", HttpVersion::Http1_1);
    let huge_val: String = format!("big={}", "x".repeat(SET_COOKIE_STACK_CAP + 32));
    add_resp_hdr(&mut none_resp, SET_COOKIE_HEADER, &huge_val);
    add_resp_hdr(&mut none_resp, SET_COOKIE_HEADER, "__Host-unmanaged=1");
    assert_eq!(none_ss.apply_response(&mut none_resp), 2);
    let none_vals: Vec<String> = get_resp_set_cookies(&none_resp, SET_COOKIE_HEADER);
    assert!(none_vals[0].ends_with("; Secure; SameSite=None"));
    assert!(none_vals[1].ends_with("; Secure; SameSite=None"));
    let auditor: CookiePrefixGuardEngine = CookiePrefixGuardEngine::compile(
        CookiePrefixGuardConfig::from_preset(CookiePrefixPreset::AuditOnly)
            .with_enforce_http_only(true),
    )
    .unwrap();
    let mut aud_resp: Context = make_ctx("/ok", HttpVersion::Http1_1);
    add_resp_hdr(&mut aud_resp, SET_COOKIE_HEADER, "__Host-bad=1");
    add_resp_hdr(&mut aud_resp, SET_COOKIE_HEADER, "ok=1");
    assert_eq!(auditor.apply_response(&mut aud_resp), 0);
    assert_eq!(auditor.metrics().get_set_cookie_audited(), 1);
    assert_eq!(auditor.metrics().get_set_cookie_compliant(), 1);
    let only_http_only: CookiePrefixGuardEngine = CookiePrefixGuardEngine::compile(
        CookiePrefixGuardConfig::from_preset(CookiePrefixPreset::Disabled)
            .with_enforce_http_only(true),
    )
    .unwrap();
    let mut ho_resp: Context = make_ctx("/ok", HttpVersion::Http1_1);
    add_resp_hdr(&mut ho_resp, SET_COOKIE_HEADER, "a=1");
    assert_eq!(only_http_only.apply_response(&mut ho_resp), 1);
    let only_sec: CookiePrefixGuardEngine = CookiePrefixGuardEngine::compile(
        CookiePrefixGuardConfig::from_preset(CookiePrefixPreset::Disabled)
            .with_enforce_secure(true),
    )
    .unwrap();
    let mut sec_resp: Context = make_ctx("/ok", HttpVersion::Http1_1);
    add_resp_hdr(&mut sec_resp, SET_COOKIE_HEADER, "a=1");
    assert_eq!(only_sec.apply_response(&mut sec_resp), 1);
    let disabled: CookiePrefixGuardEngine = CookiePrefixGuardEngine::compile(
        CookiePrefixGuardConfig::from_preset(CookiePrefixPreset::Disabled),
    )
    .unwrap();
    let mut dis_resp: Context = make_ctx("/ok", HttpVersion::Http1_1);
    add_resp_hdr(&mut dis_resp, SET_COOKIE_HEADER, "__Host-bad=1");
    assert_eq!(disabled.apply_response(&mut dis_resp), 0);
    assert_eq!(disabled.metrics().get_responses_bypassed(), 1);
}

#[test]
fn path_action_matrix_and_suppress_response() {
    let cfg: CookiePrefixGuardConfig =
        CookiePrefixGuardConfig::from_preset(CookiePrefixPreset::StrictRfc6265bis)
            .with_path_rule(CookiePrefixPathRule::exact(
                "/bypass",
                CookiePrefixPathAction::Bypass,
            ))
            .with_path_rule(CookiePrefixPathRule::exact(
                "/req-only",
                CookiePrefixPathAction::RequestOnly,
            ))
            .with_path_rule(CookiePrefixPathRule::exact(
                "/resp-only",
                CookiePrefixPathAction::ResponseOnly,
            ))
            .with_path_rule(CookiePrefixPathRule::exact(
                "/audit",
                CookiePrefixPathAction::AuditOnly,
            ));
    let engine: CookiePrefixGuardEngine = CookiePrefixGuardEngine::compile(cfg).unwrap();
    let mut b_ctx: Context = make_ctx("/bypass", HttpVersion::Http1_1);
    set_req_hdr(&mut b_ctx, COOKIE_HEADER, "__Host-x=1");
    add_resp_hdr(&mut b_ctx, SET_COOKIE_HEADER, "__Host-y=2");
    assert_eq!(engine.apply_request(&mut b_ctx), Status::Continue);
    assert_eq!(engine.apply_response(&mut b_ctx), 0);
    let mut r_ctx: Context = make_ctx("/req-only", HttpVersion::Http1_1);
    assert_eq!(engine.apply_request(&mut r_ctx), Status::Continue);
    add_resp_hdr(&mut r_ctx, SET_COOKIE_HEADER, "__Host-y=2");
    assert_eq!(engine.apply_response(&mut r_ctx), 0);
    let mut ro_ctx: Context = make_ctx("/resp-only", HttpVersion::Http1_1);
    set_req_hdr(&mut ro_ctx, COOKIE_HEADER, "__Host-x=1");
    add_resp_hdr(&mut ro_ctx, SET_COOKIE_HEADER, "__Host-y=2");
    assert_eq!(engine.apply_request(&mut ro_ctx), Status::Continue);
    assert_eq!(engine.apply_response(&mut ro_ctx), 1);
    let mut a_ctx: Context = make_ctx("/audit", HttpVersion::Http1_1);
    set_req_hdr(&mut a_ctx, COOKIE_HEADER, "__Host-x=1; bad");
    add_resp_hdr(&mut a_ctx, SET_COOKIE_HEADER, "__Host-y=2");
    assert_eq!(engine.apply_request(&mut a_ctx), Status::Continue);
    assert_eq!(engine.apply_response(&mut a_ctx), 0);
    let mut sup_ctx: Context = make_ctx("/normal", HttpVersion::Http1_1);
    CookiePrefixGuardPlugin::suppress_response_for_request(&mut sup_ctx);
    add_resp_hdr(&mut sup_ctx, SET_COOKIE_HEADER, "__Host-y=2");
    assert_eq!(engine.apply_response(&mut sup_ctx), 0);
    let mut direct_bypass: Context = make_ctx("/bypass", HttpVersion::Http1_1);
    add_resp_hdr(&mut direct_bypass, SET_COOKIE_HEADER, "__Host-y=2");
    assert_eq!(engine.apply_response(&mut direct_bypass), 0);
    let mut direct_req_only: Context = make_ctx("/req-only", HttpVersion::Http1_1);
    add_resp_hdr(&mut direct_req_only, SET_COOKIE_HEADER, "__Host-y=2");
    assert_eq!(engine.apply_response(&mut direct_req_only), 0);
    let disabled_req_only: CookiePrefixGuardEngine = CookiePrefixGuardEngine::compile(
        CookiePrefixGuardConfig::from_preset(CookiePrefixPreset::Disabled).with_path_rule(
            CookiePrefixPathRule::exact("/req-only", CookiePrefixPathAction::RequestOnly),
        ),
    )
    .unwrap();
    let mut dro_ctx: Context = make_ctx("/req-only", HttpVersion::Http1_1);
    assert_eq!(
        disabled_req_only.apply_request(&mut dro_ctx),
        Status::Continue
    );
    let partial_audit: CookiePrefixGuardEngine = CookiePrefixGuardEngine::compile(
        CookiePrefixGuardConfig::from_preset(CookiePrefixPreset::Disabled)
            .with_inbound_prefix_action(InboundPrefixAction::Block)
            .with_enforce_http_only(true)
            .with_path_rule(CookiePrefixPathRule::exact(
                "/audit-disabled-malf",
                CookiePrefixPathAction::AuditOnly,
            )),
    )
    .unwrap();
    let mut pa_ctx: Context = make_ctx("/audit-disabled-malf", HttpVersion::Http1_1);
    set_req_hdr(&mut pa_ctx, COOKIE_HEADER, "__Host-a=1");
    add_resp_hdr(&mut pa_ctx, SET_COOKIE_HEADER, "s=1");
    assert_eq!(partial_audit.apply_request(&mut pa_ctx), Status::Continue);
    assert_eq!(partial_audit.apply_response(&mut pa_ctx), 1);
    let partial_audit2: CookiePrefixGuardEngine = CookiePrefixGuardEngine::compile(
        CookiePrefixGuardConfig::from_preset(CookiePrefixPreset::Disabled)
            .with_malformed_cookie_action(MalformedCookieAction::Block)
            .with_path_rule(CookiePrefixPathRule::exact(
                "/audit-disabled-pref",
                CookiePrefixPathAction::AuditOnly,
            )),
    )
    .unwrap();
    let mut pa2_ctx: Context = make_ctx("/audit-disabled-pref", HttpVersion::Http1_1);
    set_req_hdr(&mut pa2_ctx, COOKIE_HEADER, "bad");
    assert_eq!(partial_audit2.apply_request(&mut pa2_ctx), Status::Continue);
}

#[tokio::test]
async fn global_plugin_lifecycle_and_hooks_full_coverage() {
    let (mut stream, written): (Stream, Arc<Mutex<Vec<u8>>>) = make_mock_stream();
    let mut uninit_ctx: Context = make_ctx("/pre-init", HttpVersion::Http1_1);
    if !CookiePrefixGuardPlugin::is_initialized() {
        assert!(CookiePrefixGuardPlugin::get().is_none());
        assert!(CookiePrefixGuardPlugin::metrics().is_none());
        assert_eq!(
            CookiePrefixGuardRequestHook::try_handle_sync(&mut stream, &mut uninit_ctx),
            Some(Status::Continue)
        );
        let h_req: CookiePrefixGuardRequestHook =
            CookiePrefixGuardRequestHook::new(&mut stream, &mut uninit_ctx).await;
        assert_eq!(
            h_req.handle(&mut stream, &mut uninit_ctx).await,
            Status::Continue
        );
        assert_eq!(
            CookiePrefixGuardResponseHook::try_handle_sync(&mut stream, &mut uninit_ctx),
            Some(Status::Continue)
        );
        let cfg: CookiePrefixGuardConfig =
            CookiePrefixGuardConfig::from_preset(CookiePrefixPreset::StrictRfc6265bis);
        let _engine: CookiePrefixGuardEngine = CookiePrefixGuardPlugin::init(cfg.clone()).unwrap();
        assert_eq!(
            CookiePrefixGuardPlugin::init(cfg).unwrap_err(),
            CookiePrefixError::AlreadyInitialized
        );
    }
    assert!(CookiePrefixGuardPlugin::is_initialized());
    assert!(CookiePrefixGuardPlugin::get().is_some());
    assert!(CookiePrefixGuardPlugin::metrics().is_some());
    let mut ok_ctx: Context = make_ctx("/ok", HttpVersion::Http1_1);
    set_req_hdr(&mut ok_ctx, X_FORWARDED_PROTO_HEADER, "https");
    set_req_hdr(&mut ok_ctx, COOKIE_HEADER, "__Host-s=1");
    assert_eq!(
        CookiePrefixGuardRequestHook::try_handle_sync(&mut stream, &mut ok_ctx),
        Some(Status::Continue)
    );
    let ok_hook: CookiePrefixGuardRequestHook =
        CookiePrefixGuardRequestHook::new(&mut stream, &mut ok_ctx).await;
    assert_eq!(
        ok_hook.handle(&mut stream, &mut ok_ctx).await,
        Status::Continue
    );
    let mut h2_reject_ctx: Context = make_ctx("/h2", HttpVersion::Http2);
    set_req_hdr(&mut h2_reject_ctx, COOKIE_HEADER, "__Host-s=1");
    assert_eq!(
        CookiePrefixGuardRequestHook::try_handle_sync(&mut stream, &mut h2_reject_ctx),
        Some(Status::Reject)
    );
    let mut h1_reject_ctx: Context = make_ctx("/h1", HttpVersion::Http1_1);
    set_req_hdr(&mut h1_reject_ctx, COOKIE_HEADER, "__Host-s=1");
    assert_eq!(
        CookiePrefixGuardRequestHook::try_handle_sync(&mut stream, &mut h1_reject_ctx),
        None
    );
    let hook_deferred: CookiePrefixGuardRequestHook =
        CookiePrefixGuardRequestHook::new(&mut stream, &mut h1_reject_ctx).await;
    assert_eq!(
        hook_deferred.handle(&mut stream, &mut h1_reject_ctx).await,
        Status::Reject
    );
    assert_eq!(written.lock().unwrap().as_slice(), WIRE_400_INSECURE_PREFIX);
    written.lock().unwrap().clear();
    let mut h1_direct_async_ctx: Context = make_ctx("/h1-direct", HttpVersion::Http1_1);
    set_req_hdr(&mut h1_direct_async_ctx, COOKIE_HEADER, "bad\x01=1");
    let hook_direct: CookiePrefixGuardRequestHook =
        CookiePrefixGuardRequestHook::new(&mut stream, &mut h1_direct_async_ctx).await;
    assert_eq!(
        hook_direct
            .handle(&mut stream, &mut h1_direct_async_ctx)
            .await,
        Status::Reject
    );
    assert_eq!(
        written.lock().unwrap().as_slice(),
        WIRE_400_MALFORMED_COOKIE
    );
    let mut resp_ctx: Context = make_ctx("/resp", HttpVersion::Http1_1);
    add_resp_hdr(&mut resp_ctx, SET_COOKIE_HEADER, "__Host-bad=1");
    assert_eq!(
        CookiePrefixGuardResponseHook::try_handle_sync(&mut stream, &mut resp_ctx),
        Some(Status::Continue)
    );
    assert!(
        !resp_ctx
            .get_response()
            .get_headers()
            .contains_key(SET_COOKIE_HEADER)
    );
    add_resp_hdr(&mut resp_ctx, SET_COOKIE_HEADER, "__Secure-bad=1");
    let resp_hook: CookiePrefixGuardResponseHook =
        CookiePrefixGuardResponseHook::new(&mut stream, &mut resp_ctx).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut resp_ctx).await,
        Status::Continue
    );
    assert!(
        !resp_ctx
            .get_response()
            .get_headers()
            .contains_key(SET_COOKIE_HEADER)
    );
}

#[test]
fn host_cookie_duplicate_root_and_non_root_path_is_hardened() {
    let strict: CookiePrefixGuardEngine = CookiePrefixGuardEngine::compile(
        CookiePrefixGuardConfig::from_preset(CookiePrefixPreset::StrictRfc6265bis),
    )
    .unwrap();
    let mut ctx_drop: Context = make_ctx("/account", HttpVersion::Http1_1);
    add_resp_hdr(
        &mut ctx_drop,
        SET_COOKIE_HEADER,
        "__Host-dup=1; Secure; Path=/; Path=/admin",
    );
    assert_eq!(strict.apply_response(&mut ctx_drop), 1);
    assert!(get_resp_set_cookies(&ctx_drop, SET_COOKIE_HEADER).is_empty());
    let mut cfg: CookiePrefixGuardConfig = CookiePrefixGuardConfig::default();
    cfg.set_response_prefix_mode(ResponsePrefixMode::AutoHarden);
    let harden: CookiePrefixGuardEngine = CookiePrefixGuardEngine::compile(cfg).unwrap();
    let mut ctx: Context = make_ctx("/account", HttpVersion::Http1_1);
    add_resp_hdr(
        &mut ctx,
        SET_COOKIE_HEADER,
        "__Host-dup=1; Secure; Path=/; Path=/admin",
    );
    let changed: usize = harden.apply_response(&mut ctx);
    assert_eq!(changed, 1);
    let out: Vec<String> = get_resp_set_cookies(&ctx, SET_COOKIE_HEADER);
    assert_eq!(out, vec!["__Host-dup=1; Secure; Path=/".to_string()]);
    let mut ctx_nopath: Context = make_ctx("/account", HttpVersion::Http1_1);
    add_resp_hdr(
        &mut ctx_nopath,
        SET_COOKIE_HEADER,
        "__Host-nopath=1; Secure",
    );
    assert_eq!(harden.apply_response(&mut ctx_nopath), 1);
    assert_eq!(
        get_resp_set_cookies(&ctx_nopath, SET_COOKIE_HEADER),
        vec!["__Host-nopath=1; Secure; Path=/".to_string()]
    );
}

#[test]
fn microbenchmark_cookie_prefix_guard_hot_paths() {
    let engine: CookiePrefixGuardEngine = CookiePrefixGuardEngine::compile(
        CookiePrefixGuardConfig::from_preset(CookiePrefixPreset::AutoHardenAll),
    )
    .unwrap();
    let iterations: usize = 50_000;
    let mut req_ctx: Context = make_ctx("/api/orders", HttpVersion::Http1_1);
    set_req_hdr(&mut req_ctx, X_FORWARDED_PROTO_HEADER, "https");
    set_req_hdr(
        &mut req_ctx,
        COOKIE_HEADER,
        "__Host-session=eyJhbGciOiJIUzI1NiJ9; __Secure-csrf=9f8e7d6c; theme=dark; locale=en-US",
    );
    let t0: Instant = Instant::now();
    for _ in 0..iterations {
        let st: Status = engine.apply_request(&mut req_ctx);
        assert_eq!(st, Status::Continue);
    }
    let req_ns: f64 = t0.elapsed().as_nanos() as f64 / iterations as f64;
    let mut no_sc_ctx: Context = make_ctx("/api/orders", HttpVersion::Http1_1);
    add_resp_hdr(&mut no_sc_ctx, "content-type", "application/json");
    let t1: Instant = Instant::now();
    for _ in 0..iterations {
        let changed: usize = engine.apply_response(&mut no_sc_ctx);
        assert_eq!(changed, 0);
    }
    let resp_fast_ns: f64 = t1.elapsed().as_nanos() as f64 / iterations as f64;
    let mut sc_ctx: Context = make_ctx("/api/orders", HttpVersion::Http1_1);
    let t2: Instant = Instant::now();
    for _ in 0..iterations {
        sc_ctx.get_mut_response().get_mut_headers().clear();
        add_resp_hdr(
            &mut sc_ctx,
            SET_COOKIE_HEADER,
            "__Host-session=abc123; Domain=example.com; Path=/app; Max-Age=3600",
        );
        let changed: usize = engine.apply_response(&mut sc_ctx);
        assert_eq!(changed, 1);
    }
    let resp_harden_ns: f64 = t2.elapsed().as_nanos() as f64 / iterations as f64;
    assert!(req_ns >= 0.0 && resp_fast_ns >= 0.0 && resp_harden_ns >= 0.0);
    println!(
        "cookie_prefix_guard bench: req_scan={req_ns:.1}ns/op resp_no_set_cookie={resp_fast_ns:.1}ns/op resp_harden={resp_harden_ns:.1}ns/op"
    );
}

#[test]
fn cookie_prefix_guard_full_branch_edge_cases() {
    let mut c_hdrs: Context = make_ctx("/x", HttpVersion::Http1_1);
    set_req_hdr(&mut c_hdrs, "x-len6", "v");
    set_req_hdr(&mut c_hdrs, "x-forwarded-prot0", "https");
    set_req_hdr(&mut c_hdrs, "forwarde0", "proto=https");
    let _: Option<VecDeque<String>> = c_hdrs
        .get_mut_request()
        .get_mut_headers()
        .insert(COOKIE_HEADER.to_owned(), VecDeque::new());
    assert_eq!(scan_secure_and_cookie(&c_hdrs, false, true), (false, None));
    assert_eq!(scan_secure_and_cookie(&c_hdrs, false, false), (false, None));
    assert_eq!(scan_secure_and_cookie(&c_hdrs, true, true), (true, None));

    let mut large_req: Context = make_ctx("/x", HttpVersion::Http1_1);
    large_req.get_mut_request().get_mut_headers().reserve(32);
    set_req_hdr(&mut large_req, "x-other", "1");
    assert_eq!(
        scan_secure_and_cookie(&large_req, false, false),
        (false, None)
    );
    assert_eq!(
        scan_secure_and_cookie(&large_req, false, true),
        (false, None)
    );
    set_req_hdr(&mut large_req, X_FORWARDED_PROTO_HEADER, "http");
    set_req_hdr(&mut large_req, FORWARDED_HEADER, "proto=http");
    assert_eq!(
        scan_secure_and_cookie(&large_req, false, true),
        (false, None)
    );
    let mut large_fwd: Context = make_ctx("/x", HttpVersion::Http1_1);
    large_fwd.get_mut_request().get_mut_headers().reserve(32);
    set_req_hdr(&mut large_fwd, FORWARDED_HEADER, "proto=https");
    assert_eq!(
        scan_secure_and_cookie(&large_fwd, false, true),
        (true, None)
    );
    let mut large_xfp: Context = make_ctx("/x", HttpVersion::Http1_1);
    large_xfp.get_mut_request().get_mut_headers().reserve(32);
    set_req_hdr(&mut large_xfp, X_FORWARDED_PROTO_HEADER, "https");
    set_req_hdr(&mut large_xfp, COOKIE_HEADER, "a=1");
    assert!(scan_secure_and_cookie(&large_xfp, false, true).0);
    assert!(scan_secure_and_cookie(&large_xfp, false, true).1.is_some());

    let mut small_attr: Context = make_ctx("/x", HttpVersion::Http1_1);
    small_attr.set_attribute("other", 1u8);
    assert!(find_state_ref(&small_attr).is_none());
    stash_state_in_place(&mut small_attr, CookiePrefixState::default());
    assert!(find_state_ref(&small_attr).is_some());
    let shared_st: ArcAnySendSync =
        Arc::clone(small_attr.get_attributes().get(ATTR_MAP_KEY_STATE).unwrap());
    stash_state_in_place(&mut small_attr, CookiePrefixState::default());
    let _keep_st: ArcAnySendSync = shared_st;
    let mut wrong_st: Context = make_ctx("/x", HttpVersion::Http1_1);
    let _: Option<ArcAnySendSync> = wrong_st
        .get_mut_attributes()
        .insert(ATTR_MAP_KEY_STATE.to_owned(), Arc::new(7u8));
    stash_state_in_place(&mut wrong_st, CookiePrefixState::default());
    assert!(find_state_ref(&wrong_st).is_some());

    let mut large_attr: Context = make_ctx("/x", HttpVersion::Http1_1);
    large_attr.get_mut_attributes().reserve(32);
    large_attr.set_attribute("other", 1u8);
    assert!(find_state_ref(&large_attr).is_none());
    stash_state_in_place(&mut large_attr, CookiePrefixState::default());
    stash_state_in_place(&mut large_attr, CookiePrefixState::default());
    assert!(find_state_ref(&large_attr).is_some());
    set_context_attr_reusing_slot(&mut large_attr, ATTR_MAP_KEY_STATE, Arc::new(true));
    set_context_attr_reusing_slot(&mut large_attr, ATTR_MAP_KEY_STATE, Arc::new(true));
    let mut empty_sup: Context = make_ctx("/x", HttpVersion::Http1_1);
    set_context_attr_reusing_slot(&mut empty_sup, ATTR_MAP_KEY_STATE, Arc::new(true));
    set_context_attr_reusing_slot(&mut empty_sup, ATTR_MAP_KEY_STATE, Arc::new(false));

    let long_exact: String = format!("/{}", "a".repeat(70));
    let path_eng: CookiePrefixGuardEngine = CookiePrefixGuardEngine::compile(
        CookiePrefixGuardConfig::default()
            .with_path_rule(CookiePrefixPathRule::exact(
                "/",
                CookiePrefixPathAction::Bypass,
            ))
            .with_path_rule(CookiePrefixPathRule::exact(
                long_exact.clone(),
                CookiePrefixPathAction::Bypass,
            ))
            .with_path_rule(CookiePrefixPathRule::exact(
                "/exact1",
                CookiePrefixPathAction::Bypass,
            ))
            .with_path_rule(CookiePrefixPathRule::prefix(
                "/ab",
                CookiePrefixPathAction::AuditOnly,
            ))
            .with_path_rule(CookiePrefixPathRule::prefix(
                "/cd",
                CookiePrefixPathAction::AuditOnly,
            ))
            .with_path_rule(CookiePrefixPathRule::prefix(
                "/abcd",
                CookiePrefixPathAction::AuditOnly,
            ))
            .with_path_rule(CookiePrefixPathRule::prefix(
                "/",
                CookiePrefixPathAction::ResponseOnly,
            )),
    )
    .unwrap();
    let mut r_ctx: Context = make_ctx("/", HttpVersion::Http1_1);
    assert_eq!(path_eng.apply_request(&mut r_ctx), Status::Continue);
    let mut l_ctx: Context = make_ctx(&long_exact, HttpVersion::Http1_1);
    assert_eq!(path_eng.apply_request(&mut l_ctx), Status::Continue);
    let mut m_ctx: Context = make_ctx("/exact2", HttpVersion::Http1_1);
    assert_eq!(path_eng.apply_request(&mut m_ctx), Status::Continue);
    let mut s_ctx: Context = make_ctx("/x", HttpVersion::Http1_1);
    assert_eq!(path_eng.apply_request(&mut s_ctx), Status::Continue);

    let no_exact_eng: CookiePrefixGuardEngine =
        CookiePrefixGuardEngine::compile(CookiePrefixGuardConfig::default().with_path_rule(
            CookiePrefixPathRule::prefix("/only-pref", CookiePrefixPathAction::Bypass),
        ))
        .unwrap();
    let mut np_ctx: Context = make_ctx("/other", HttpVersion::Http1_1);
    assert_eq!(no_exact_eng.apply_request(&mut np_ctx), Status::Continue);
    let no_pref_eng: CookiePrefixGuardEngine =
        CookiePrefixGuardEngine::compile(CookiePrefixGuardConfig::default().with_path_rule(
            CookiePrefixPathRule::exact("/only-exact", CookiePrefixPathAction::Bypass),
        ))
        .unwrap();
    let mut ne_ctx: Context = make_ctx("/other", HttpVersion::Http1_1);
    assert_eq!(no_pref_eng.apply_request(&mut ne_ctx), Status::Continue);

    let harden_eng: CookiePrefixGuardEngine = CookiePrefixGuardEngine::compile(
        CookiePrefixGuardConfig::from_preset(CookiePrefixPreset::AutoHardenAll),
    )
    .unwrap();
    let mut resp_no_sc: Context = make_ctx("/app", HttpVersion::Http1_1);
    add_resp_hdr(&mut resp_no_sc, "x-12345678", "v");
    assert_eq!(harden_eng.apply_response(&mut resp_no_sc), 0);
    let mut resp_ctx: Context = make_ctx("/app", HttpVersion::Http1_1);
    add_resp_hdr(&mut resp_ctx, "x-12345678", "v");
    add_resp_hdr(
        &mut resp_ctx,
        SET_COOKIE_HEADER,
        "__Host-a=1; Xyz1=a; Xyz123=b; Xyz12345=c; Path=/bad; SameSite=Laxx",
    );
    assert_eq!(harden_eng.apply_response(&mut resp_ctx), 1);
    let mut resp_ctx2: Context = make_ctx("/app", HttpVersion::Http1_1);
    add_resp_hdr(
        &mut resp_ctx2,
        SET_COOKIE_HEADER,
        "plain=1; Xyz1=a; Xyz123=b; Xyz12345=c; SameSite=None",
    );
    assert_eq!(harden_eng.apply_response(&mut resp_ctx2), 1);
    assert!(
        CookiePrefixGuardPlugin::init(CookiePrefixGuardConfig::default().with_path_rule(
            CookiePrefixPathRule::exact("bad", CookiePrefixPathAction::Bypass)
        ))
        .is_err()
    );
    let strip_eng: CookiePrefixGuardEngine = CookiePrefixGuardEngine::compile(
        CookiePrefixGuardConfig::default()
            .with_inbound_prefix_action(InboundPrefixAction::Strip)
            .with_assume_secure_transport(false),
    )
    .unwrap();
    let mut multi_cookie_ctx: Context = Context::default();
    multi_cookie_ctx
        .get_mut_request()
        .set_path("/app".to_owned());
    let mut multi_dq: VecDeque<String> = VecDeque::new();
    multi_dq.push_back("clean=3".to_owned());
    multi_dq.push_back("__Host-bad=1; ok=2".to_owned());
    multi_dq.push_back("clean2=4".to_owned());
    let _: Option<VecDeque<String>> = multi_cookie_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(COOKIE_HEADER.to_owned(), multi_dq);
    assert_eq!(
        strip_eng.apply_request(&mut multi_cookie_ctx),
        Status::Continue
    );
}
