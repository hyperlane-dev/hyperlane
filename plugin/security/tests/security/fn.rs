use super::*;

fn to_hex(bytes: &[u8]) -> String {
    let mut out: String = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[test]
fn test_security_sha256_and_rfc4231_hmac_vectors() {
    let abc_hash: [u8; 32] = SecurityPlugin::sha256(b"abc");
    assert_eq!(
        to_hex(&abc_hash),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let case1_key: [u8; 20] = [0x0bu8; 20];
    let case1_mac: [u8; 32] = SecurityPlugin::hmac_sha256(&case1_key, b"Hi There");
    assert_eq!(
        to_hex(&case1_mac),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    let case2_mac: [u8; 32] = SecurityPlugin::hmac_sha256(b"Jefe", b"what do ya want for nothing?");
    assert_eq!(
        to_hex(&case2_mac),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    let case6_key: [u8; 131] = [0xaau8; 131];
    let case6_mac: [u8; 32] = SecurityPlugin::hmac_sha256(
        &case6_key,
        b"Test Using Larger Than Block-Size Key - Hash Key First",
    );
    assert_eq!(
        to_hex(&case6_mac),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );
}

#[test]
fn test_security_headers_csrf_and_request_guards() {
    let secret: &[u8] = b"super-secret-csrf-signing-key";
    let mut guard: RequestGuardConfig = RequestGuardConfig::default();
    guard
        .set_max_body_bytes(64)
        .set_max_uri_bytes(64)
        .set_allowed_hosts(vec!["api.example.com".to_owned()]);
    let cfg: SecurityConfig = SecurityConfig::strict()
        .with_csrf(CsrfConfig::enabled(secret.to_vec()))
        .with_guard(guard);
    let plugin: SecurityPlugin = SecurityPlugin::new(cfg, Vec::new());
    let token: String = SecurityPlugin::issue_csrf_token(secret, "nonce-12345");
    assert!(SecurityPlugin::verify_csrf_token(secret, &token));
    assert!(!SecurityPlugin::verify_csrf_token(b"wrong-secret", &token));
    let mut ok_ctx: Context = Context::default();
    ok_ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/v1/orders".to_owned())
        .set_body(b"{\"item\":1}".to_vec());
    ok_ctx.get_mut_request().get_mut_headers().insert(
        HOST.to_owned(),
        VecDeque::from(["api.example.com".to_owned()]),
    );
    ok_ctx.get_mut_request().get_mut_headers().insert(
        DEFAULT_CSRF_HEADER_NAME.to_owned(),
        VecDeque::from([token.clone()]),
    );
    ok_ctx.get_mut_request().get_mut_headers().insert(
        COOKIE.to_owned(),
        VecDeque::from([format!("{DEFAULT_CSRF_COOKIE_NAME}={token}")]),
    );
    assert_eq!(plugin.inspect_request(&ok_ctx), Ok(()));
    ok_ctx.get_mut_response().set_header(X_POWERED_BY, "legacy");
    plugin.apply_headers(ok_ctx.get_mut_response());
    assert_eq!(
        ok_ctx
            .get_response()
            .try_get_header_back(STRICT_TRANSPORT_SECURITY)
            .as_deref(),
        Some(DEFAULT_HSTS_VALUE)
    );
    assert_eq!(
        ok_ctx
            .get_response()
            .try_get_header_back(X_FRAME_OPTIONS)
            .as_deref(),
        Some(DEFAULT_X_FRAME_OPTIONS)
    );
    assert_eq!(
        ok_ctx
            .get_response()
            .try_get_header_back(X_CONTENT_TYPE_OPTIONS)
            .as_deref(),
        Some(DEFAULT_X_CONTENT_TYPE_OPTIONS)
    );
    assert!(
        ok_ctx
            .get_response()
            .try_get_header_back(X_POWERED_BY)
            .is_none()
    );
    let mut trav_ctx: Context = Context::default();
    trav_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/files/%2e%2e/etc/passwd".to_owned());
    trav_ctx.get_mut_request().get_mut_headers().insert(
        HOST.to_owned(),
        VecDeque::from(["api.example.com".to_owned()]),
    );
    assert_eq!(
        plugin.inspect_request(&trav_ctx),
        Err(SecurityViolation::PathTraversal)
    );
    let mut bad_host: Context = Context::default();
    bad_host
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/ok".to_owned());
    bad_host.get_mut_request().get_mut_headers().insert(
        HOST.to_owned(),
        VecDeque::from(["evil.attacker".to_owned()]),
    );
    assert_eq!(
        plugin.inspect_request(&bad_host),
        Err(SecurityViolation::InvalidHost)
    );
    let mut bad_csrf: Context = Context::default();
    bad_csrf
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/v1/orders".to_owned());
    bad_csrf.get_mut_request().get_mut_headers().insert(
        HOST.to_owned(),
        VecDeque::from(["api.example.com".to_owned()]),
    );
    assert_eq!(
        plugin.inspect_request(&bad_csrf),
        Err(SecurityViolation::CsrfInvalid)
    );
}

struct BlockHeaderRule;

impl SecurityRule for BlockHeaderRule {
    fn inspect(&self, ctx: &Context) -> Result<(), SecurityViolation> {
        if get_request_header_back_ref(ctx.get_request(), "x-block").is_some() {
            return Err(SecurityViolation::Custom {
                status_code: 418,
                message: "teapot".to_owned(),
            });
        }
        Ok(())
    }
}

#[test]
fn test_security_sha256_scalar_padding_and_crypto_helpers() {
    let mut scalar_state: [u32; 8] = SHA256_INIT;
    let mut abc_block: [u8; 64] = [0u8; 64];
    abc_block[0] = b'a';
    abc_block[1] = b'b';
    abc_block[2] = b'c';
    abc_block[3] = 0x80;
    abc_block[56..64].copy_from_slice(&(24u64).to_be_bytes());
    sha256_compress_scalar(&mut scalar_state, &abc_block);
    assert_eq!(
        sha256_state_to_bytes(&scalar_state),
        SecurityPlugin::sha256(b"abc")
    );
    let msg_60: [u8; 60] = [b'x'; 60];
    let digest_60: [u8; 32] = SecurityPlugin::sha256(&msg_60);
    let mut ref_state: [u32; 8] = SHA256_INIT;
    let mut b1: [u8; 64] = [0u8; 64];
    b1[..60].copy_from_slice(&msg_60);
    b1[60] = 0x80;
    sha256_compress_scalar(&mut ref_state, &b1);
    let mut b2: [u8; 64] = [0u8; 64];
    b2[56..64].copy_from_slice(&(480u64).to_be_bytes());
    sha256_compress_scalar(&mut ref_state, &b2);
    assert_eq!(digest_60, sha256_state_to_bytes(&ref_state));
    assert!(!SecurityPlugin::constant_time_eq(b"short", b"longer"));
    assert!(SecurityPlugin::constant_time_eq(
        b"0123456789",
        b"0123456789"
    ));
    assert!(!SecurityPlugin::constant_time_eq(
        b"0123456789",
        b"0123456780"
    ));
    assert!(!SecurityPlugin::constant_time_eq(
        b"0123456789",
        b"X123456789"
    ));
    assert!(!SecurityPlugin::verify_csrf_token(b"k", "no-dot-here"));
    assert!(!SecurityPlugin::verify_csrf_token(
        b"k",
        &format!(".{}", "0".repeat(64))
    ));
    assert!(!SecurityPlugin::verify_csrf_token(b"k", "nonce.short"));
    let pre: HmacSha256Key = precompute_hmac_sha256_key(b"k");
    assert!(!verify_csrf_token_with_key(&pre, "no-dot"));
    assert!(!verify_csrf_token_with_key(
        &pre,
        &format!(".{}", "0".repeat(64))
    ));
    assert!(!verify_csrf_token_with_key(&pre, "nonce.short"));
    assert!(!is_valid_cookie_name(""));
    assert!(is_valid_cookie_name("csrf_token"));
    assert!(!is_valid_cookie_name("bad name"));
    assert!(is_valid_header_value("ok\tvalue"));
    assert!(!is_valid_header_value("bad\r\nvalue"));
    assert!(!is_valid_header_value("bad\x7fvalue"));
    assert!(is_csrf_safe_method(&Method::Get));
    assert!(is_csrf_safe_method(&Method::Head));
    assert!(is_csrf_safe_method(&Method::Options));
    assert!(is_csrf_safe_method(&Method::Trace));
    assert!(!is_csrf_safe_method(&Method::Post));
}

#[test]
fn test_security_path_traversal_cookies_and_header_lookup() {
    assert!(!SecurityPlugin::has_path_traversal("/ok"));
    assert!(!SecurityPlugin::has_path_traversal("/api/v1/users/profile"));
    assert!(!SecurityPlugin::has_path_traversal("/file.txt"));
    assert!(!SecurityPlugin::has_path_traversal("/a%20b"));
    assert!(SecurityPlugin::has_path_traversal("/a\\b"));
    assert!(SecurityPlugin::has_path_traversal("/a\0b"));
    assert!(SecurityPlugin::has_path_traversal("/abc\\defgh"));
    assert!(SecurityPlugin::has_path_traversal("/abc\0defgh"));
    assert!(SecurityPlugin::has_path_traversal("/abcdefgh/../x"));
    assert!(!SecurityPlugin::has_path_traversal("/abcdefgh."));
    assert!(!SecurityPlugin::has_path_traversal("/abcdefgh/.a"));
    assert!(SecurityPlugin::has_path_traversal("/abcdefgh/.%2e/x"));
    assert!(SecurityPlugin::has_path_traversal("/abcdefgh/.%2E/x"));
    assert!(!SecurityPlugin::has_path_traversal("/abcdefgh%"));
    assert!(!SecurityPlugin::has_path_traversal("/abcdefgh%2"));
    assert!(SecurityPlugin::has_path_traversal("/abcdefgh%00x"));
    assert!(!SecurityPlugin::has_path_traversal("/abcdefgh%01x"));
    assert!(SecurityPlugin::has_path_traversal("/abcdefgh%5cx"));
    assert!(SecurityPlugin::has_path_traversal("/abcdefgh%5Cx"));
    assert!(!SecurityPlugin::has_path_traversal("/abcdefgh%5ax"));
    assert!(!SecurityPlugin::has_path_traversal("/abcdefgh%20x"));
    assert!(SecurityPlugin::has_path_traversal("/abcdefgh%2e."));
    assert!(!SecurityPlugin::has_path_traversal("/abcdefgh%2E"));
    assert!(SecurityPlugin::has_path_traversal("/abcdefgh%2e%2e"));
    assert!(SecurityPlugin::has_path_traversal("/abcdefgh%2E%2E"));
    assert!(!SecurityPlugin::has_path_traversal("/abcdefgh%2ex"));
    assert!(!SecurityPlugin::has_path_traversal("/abcdefgh%2e%20"));
    assert!(!SecurityPlugin::has_path_traversal("/abcdefgh%2e%3e"));
    assert!(!SecurityPlugin::has_path_traversal("/abcdefgh%2e%2a"));
    assert!(!SecurityPlugin::has_path_traversal("/abcdefgh%2e%"));
    assert_eq!(find_cookie_value("a=1", "a", false), None);
    assert_eq!(find_cookie_value("", "a", true), None);
    assert_eq!(find_cookie_value("   ;   ", "csrf", true), None);
    assert_eq!(find_cookie_value("csrf=   ", "csrf", true), Some(""));
    assert_eq!(
        find_cookie_value(
            "a=1; csrf_extra=2; csrf   ; csrf=\x01bad; csrf=\x7fbad;  csrf  =  good_val  ; tail=3",
            "csrf",
            true
        ),
        Some("good_val")
    );
    assert_eq!(
        find_cookie_value("other=1; csrf_other=2", "csrf", true),
        None
    );
    assert_eq!(
        find_cookie_value(
            " ; café=1 ; no_equals ; csrf=\x01bad ; csrf=\x7fbad ; csrf = ok_utf8 ",
            "csrf",
            true
        ),
        Some("ok_utf8")
    );
    assert_eq!(find_cookie_value("café=1; other=2", "csrf", true), None);
    let mut req: Request = Request::default();
    req.get_mut_headers()
        .insert("x-custom".to_owned(), VecDeque::from(["val".to_owned()]));
    assert_eq!(get_request_header_back_ref(&req, "x-custom"), Some("val"));
    assert_eq!(get_request_header_back_ref(&req, "X-Custom"), Some("val"));
    assert_eq!(get_request_header_back_ref(&req, "x-missing"), None);
    let long_upper: String = format!("X-{}", "A".repeat(STACK_HEADER_NAME_LEN + 5));
    assert_eq!(get_request_header_back_ref(&req, &long_upper), None);
    let mut ctx: Context = Context::default();
    assert!(take_security_reject_pending(&mut ctx).is_none());
    ctx.set_attribute("other", 1u32);
    assert!(take_security_reject_pending(&mut ctx).is_none());
    store_security_reject_pending(&mut ctx, None);
    assert!(take_security_reject_pending(&mut ctx).is_some());
    assert!(take_security_reject_pending(&mut ctx).is_none());
    store_security_reject_pending(
        &mut ctx,
        Some(Arc::from(b"HTTP/1.1 400\r\n\r\n".as_slice())),
    );
    assert!(take_security_reject_pending(&mut ctx).unwrap().is_some());
    let shared_ref: Arc<dyn Any + Send + Sync> = Arc::clone(
        ctx.get_attributes()
            .get(ATTR_SECURITY_REJECT_MAP_KEY)
            .unwrap(),
    );
    assert!(take_security_reject_pending(&mut ctx).is_none());
    store_security_reject_pending(&mut ctx, None);
    drop(shared_ref);
    ctx.get_mut_attributes()
        .insert(ATTR_SECURITY_REJECT_MAP_KEY.to_owned(), Arc::new(99usize));
    assert!(take_security_reject_pending(&mut ctx).is_none());
    store_security_reject_pending(&mut ctx, None);
    assert!(take_security_reject_pending(&mut ctx).is_some());
    assert!(SecurityPlugin::has_path_traversal(
        "/0123456789abcdef\\evil"
    ));
    assert!(SecurityPlugin::has_path_traversal(
        "/0123456789abcdef\0evil"
    ));
    assert!(!SecurityPlugin::has_path_traversal(
        "/0123456789abcdefclean"
    ));
    assert!(has_ascii_uppercase_simd(b"0123456789abcdefUPPER"));
    let mut lower_buf: [u8; 24] = [0u8; 24];
    unsafe {
        lowercase_ascii_into_ptr(b"0123456789ABCDEFGHijklmN", lower_buf.as_mut_ptr());
    }
    assert_eq!(&lower_buf, b"0123456789abcdefghijklmn");
}

#[test]
fn test_security_violations_headers_guards_and_ensure_paths() {
    let violations: [SecurityViolation; 6] = [
        SecurityViolation::BodyTooLarge,
        SecurityViolation::UriTooLong,
        SecurityViolation::InvalidHost,
        SecurityViolation::PathTraversal,
        SecurityViolation::CsrfInvalid,
        SecurityViolation::Custom {
            status_code: 418,
            message: "teapot".to_owned(),
        },
    ];
    let expected_codes: [usize; 6] = [413, 414, 400, 400, 403, 418];
    for (v, code) in violations.iter().zip(expected_codes.iter()) {
        assert_eq!(v.status_code(), *code);
        assert!(!format!("{v}").is_empty());
    }
    let default_headers: SecurityHeadersConfig = SecurityHeadersConfig::default();
    assert_eq!(default_headers.compile().len(), 7);
    let all_none_headers: SecurityHeadersConfig = SecurityHeadersConfig {
        hsts: None,
        content_security_policy: None,
        x_frame_options: None,
        x_content_type_options: None,
        referrer_policy: None,
        permissions_policy: None,
        coop: None,
        coep: None,
        corp: None,
        remove_powered_by: false,
    };
    assert!(all_none_headers.compile().is_empty());
    let all_invalid_headers: SecurityHeadersConfig = SecurityHeadersConfig {
        hsts: Some("bad\r\n".to_owned()),
        content_security_policy: Some("bad\r\n".to_owned()),
        x_frame_options: Some("bad\r\n".to_owned()),
        x_content_type_options: Some("bad\r\n".to_owned()),
        referrer_policy: Some("bad\r\n".to_owned()),
        permissions_policy: Some("bad\r\n".to_owned()),
        coop: Some("bad\r\n".to_owned()),
        coep: Some("bad\r\n".to_owned()),
        corp: Some("bad\r\n".to_owned()),
        remove_powered_by: true,
    };
    assert!(all_invalid_headers.compile().is_empty());
    let empty_hdr_plugin_rm: SecurityPlugin = SecurityPlugin::new(
        SecurityConfig::default().with_headers(all_invalid_headers),
        Vec::new(),
    );
    let mut r_empty: Response = Response::default();
    empty_hdr_plugin_rm.ensure_response_headers(&mut r_empty);
    r_empty.set_header(X_POWERED_BY, "hyperlane");
    empty_hdr_plugin_rm.ensure_response_headers(&mut r_empty);
    assert!(r_empty.try_get_header_back(X_POWERED_BY).is_none());
    let empty_hdr_plugin_keep: SecurityPlugin = SecurityPlugin::new(
        SecurityConfig::default().with_headers(all_none_headers.clone()),
        Vec::new(),
    );
    let mut r_keep: Response = Response::default();
    r_keep.set_header(X_POWERED_BY, "hyperlane");
    empty_hdr_plugin_keep.ensure_response_headers(&mut r_keep);
    assert!(r_keep.try_get_header_back(X_POWERED_BY).is_some());
    let mut one_hdr: SecurityHeadersConfig = all_none_headers;
    one_hdr.set_hsts(Some(DEFAULT_HSTS_VALUE.to_owned()));
    let one_hdr_plugin: SecurityPlugin =
        SecurityPlugin::new(SecurityConfig::default().with_headers(one_hdr), Vec::new());
    let mut r_one: Response = Response::default();
    one_hdr_plugin.ensure_response_headers(&mut r_one);
    one_hdr_plugin.ensure_response_headers(&mut r_one);
    r_one.set_header(X_POWERED_BY, "keep");
    one_hdr_plugin.ensure_response_headers(&mut r_one);
    assert!(r_one.try_get_header_back(X_POWERED_BY).is_some());
    one_hdr_plugin.apply_headers(&mut r_one);
    assert!(r_one.try_get_header_back(X_POWERED_BY).is_some());
    let strict_plugin: SecurityPlugin = SecurityPlugin::new(SecurityConfig::strict(), Vec::new());
    assert_eq!(
        strict_plugin.get_config().get_guard().get_max_uri_bytes(),
        DEFAULT_MAX_URI_BYTES
    );
    let mut r_strict: Response = Response::default();
    strict_plugin.apply_headers(&mut r_strict);
    strict_plugin.ensure_response_headers(&mut r_strict);
    r_strict.set_header(X_POWERED_BY, "rm");
    strict_plugin.ensure_response_headers(&mut r_strict);
    assert!(r_strict.try_get_header_back(X_POWERED_BY).is_none());
    let mut r_partial: Response = Response::default();
    r_partial.set_header("x-only", "1");
    strict_plugin.ensure_response_headers(&mut r_partial);
    assert!(
        r_partial
            .try_get_header_back(STRICT_TRANSPORT_SECURITY)
            .is_some()
    );
    let mut r_same_len_miss_first: Response = Response::default();
    for idx in 0..9usize {
        r_same_len_miss_first.set_header(format!("x-f-{idx}"), "1");
    }
    strict_plugin.ensure_response_headers(&mut r_same_len_miss_first);
    assert!(
        r_same_len_miss_first
            .try_get_header_back(STRICT_TRANSPORT_SECURITY)
            .is_some()
    );
    let mut r_same_len_miss_last: Response = Response::default();
    r_same_len_miss_last.set_header(STRICT_TRANSPORT_SECURITY, DEFAULT_HSTS_VALUE);
    for idx in 0..8usize {
        r_same_len_miss_last.set_header(format!("x-l-{idx}"), "1");
    }
    strict_plugin.ensure_response_headers(&mut r_same_len_miss_last);
    assert!(
        r_same_len_miss_last
            .try_get_header_back(CROSS_ORIGIN_RESOURCE_POLICY)
            .is_some()
    );
    let mut relaxed_guard: RequestGuardConfig = RequestGuardConfig::default();
    relaxed_guard
        .set_max_uri_bytes(0)
        .set_max_body_bytes(0)
        .set_block_path_traversal(false);
    let relaxed_plugin: SecurityPlugin = SecurityPlugin::new(
        SecurityConfig::default().with_guard(relaxed_guard),
        Vec::new(),
    );
    let mut relaxed_ctx: Context = Context::default();
    relaxed_ctx
        .get_mut_request()
        .set_path("/../anything".to_owned());
    assert_eq!(relaxed_plugin.inspect_request(&relaxed_ctx), Ok(()));
    let secret: &[u8] = b"csrf-secret-key";
    let mut csrf_cfg: CsrfConfig = CsrfConfig::enabled(secret.to_vec());
    csrf_cfg.set_exempt_paths(vec!["/webhook".to_owned()]);
    let mut tight_guard: RequestGuardConfig = RequestGuardConfig::default();
    tight_guard
        .set_max_uri_bytes(16)
        .set_max_body_bytes(8)
        .set_allowed_hosts(vec!["api.example.com".to_owned()]);
    let full_plugin: SecurityPlugin = SecurityPlugin::new(
        SecurityConfig::default()
            .with_guard(tight_guard)
            .with_csrf(csrf_cfg),
        vec![Arc::new(BlockHeaderRule)],
    );
    let mut uri_ctx: Context = Context::default();
    uri_ctx
        .get_mut_request()
        .set_path("/01234567890123456789".to_owned());
    assert_eq!(
        full_plugin.inspect_request(&uri_ctx),
        Err(SecurityViolation::UriTooLong)
    );
    let mut body_ctx: Context = Context::default();
    body_ctx
        .get_mut_request()
        .set_path("/ok".to_owned())
        .set_body(vec![b'a'; 16]);
    assert_eq!(
        full_plugin.inspect_request(&body_ctx),
        Err(SecurityViolation::BodyTooLarge)
    );
    let mut missing_host_ctx: Context = Context::default();
    missing_host_ctx
        .get_mut_request()
        .set_path("/ok".to_owned());
    assert_eq!(
        full_plugin.inspect_request(&missing_host_ctx),
        Err(SecurityViolation::InvalidHost)
    );
    let mut safe_get_ctx: Context = Context::default();
    safe_get_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/ok".to_owned());
    safe_get_ctx.get_mut_request().get_mut_headers().insert(
        HOST.to_owned(),
        VecDeque::from(["api.example.com".to_owned()]),
    );
    assert_eq!(full_plugin.inspect_request(&safe_get_ctx), Ok(()));
    let mut exempt_post: Context = safe_get_ctx.clone();
    exempt_post
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/webhook".to_owned());
    assert_eq!(full_plugin.inspect_request(&exempt_post), Ok(()));
    let mut no_cookie_post: Context = safe_get_ctx.clone();
    no_cookie_post.get_mut_request().set_method(Method::Post);
    no_cookie_post.get_mut_request().get_mut_headers().insert(
        DEFAULT_CSRF_HEADER_NAME.to_owned(),
        VecDeque::from(["tok".to_owned()]),
    );
    assert_eq!(
        full_plugin.inspect_request(&no_cookie_post),
        Err(SecurityViolation::CsrfInvalid)
    );
    let mut miss_cookie_key: Context = no_cookie_post.clone();
    miss_cookie_key
        .get_mut_request()
        .get_mut_headers()
        .insert(COOKIE.to_owned(), VecDeque::from(["other=val".to_owned()]));
    assert_eq!(
        full_plugin.inspect_request(&miss_cookie_key),
        Err(SecurityViolation::CsrfInvalid)
    );
    let mut mismatch_csrf: Context = no_cookie_post.clone();
    mismatch_csrf.get_mut_request().get_mut_headers().insert(
        COOKIE.to_owned(),
        VecDeque::from([format!("{DEFAULT_CSRF_COOKIE_NAME}=other")]),
    );
    assert_eq!(
        full_plugin.inspect_request(&mismatch_csrf),
        Err(SecurityViolation::CsrfInvalid)
    );
    let forged: String = SecurityPlugin::issue_csrf_token(b"wrong-key", "n1");
    let mut forged_csrf: Context = safe_get_ctx.clone();
    forged_csrf.get_mut_request().set_method(Method::Post);
    forged_csrf.get_mut_request().get_mut_headers().insert(
        DEFAULT_CSRF_HEADER_NAME.to_owned(),
        VecDeque::from([forged.clone()]),
    );
    forged_csrf.get_mut_request().get_mut_headers().insert(
        COOKIE.to_owned(),
        VecDeque::from([format!("{DEFAULT_CSRF_COOKIE_NAME}={forged}")]),
    );
    assert_eq!(
        full_plugin.inspect_request(&forged_csrf),
        Err(SecurityViolation::CsrfInvalid)
    );
    let mut custom_rule_ctx: Context = safe_get_ctx;
    custom_rule_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert("x-block".to_owned(), VecDeque::from(["1".to_owned()]));
    assert_eq!(
        full_plugin.inspect_request(&custom_rule_ctx),
        Err(SecurityViolation::Custom {
            status_code: 418,
            message: "teapot".to_owned(),
        })
    );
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

#[tokio::test]
async fn test_security_hooks_uninitialized_and_initialized() {
    let (mut stream, client): (Stream, TcpStream) = make_test_stream().await;
    let mut ctx: Context = Context::default();
    assert!(SecurityPlugin::get().is_none());
    assert_eq!(
        SecurityRequestHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let req_uninit: SecurityRequestHook = SecurityRequestHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        req_uninit.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    assert_eq!(
        SecurityResponseHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let resp_uninit: SecurityResponseHook = SecurityResponseHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        resp_uninit.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let _: &SecurityPlugin = SecurityPlugin::init(SecurityConfig::strict());
    let _: &SecurityPlugin = SecurityPlugin::init_with_rules(SecurityConfig::strict(), Vec::new());
    assert!(SecurityPlugin::get().is_some());
    let mut ok_ctx: Context = Context::default();
    ok_ctx.get_mut_request().set_path("/ok".to_owned());
    assert_eq!(
        SecurityRequestHook::try_handle_sync(&mut stream, &mut ok_ctx),
        Some(Status::Continue)
    );
    let ok_req_hook: SecurityRequestHook = SecurityRequestHook::new(&mut stream, &mut ok_ctx).await;
    assert_eq!(
        ok_req_hook.handle(&mut stream, &mut ok_ctx).await,
        Status::Continue
    );
    let mut stashed_ctx: Context = Context::default();
    stashed_ctx
        .get_mut_request()
        .set_path("/../secret".to_owned());
    assert_eq!(
        SecurityRequestHook::try_handle_sync(&mut stream, &mut stashed_ctx),
        None
    );
    let stashed_hook: SecurityRequestHook =
        SecurityRequestHook::new(&mut stream, &mut stashed_ctx).await;
    assert_eq!(
        stashed_hook.handle(&mut stream, &mut stashed_ctx).await,
        Status::Reject
    );
    let mut direct_bad_ctx: Context = Context::default();
    direct_bad_ctx
        .get_mut_request()
        .set_path("/../secret".to_owned());
    let direct_bad_hook: SecurityRequestHook =
        SecurityRequestHook::new(&mut stream, &mut direct_bad_ctx).await;
    assert_eq!(
        direct_bad_hook
            .handle(&mut stream, &mut direct_bad_ctx)
            .await,
        Status::Reject
    );
    let mut h2_bad_ctx: Context = Context::default();
    h2_bad_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http2)
        .set_path("/../secret".to_owned());
    assert_eq!(
        SecurityRequestHook::try_handle_sync(&mut stream, &mut h2_bad_ctx),
        None
    );
    let h2_bad_hook: SecurityRequestHook =
        SecurityRequestHook::new(&mut stream, &mut h2_bad_ctx).await;
    assert_eq!(
        h2_bad_hook.handle(&mut stream, &mut h2_bad_ctx).await,
        Status::Reject
    );
    let mut hdr_bad_ctx: Context = Context::default();
    hdr_bad_ctx
        .get_mut_request()
        .set_path("/../secret".to_owned());
    hdr_bad_ctx.get_mut_response().set_header("x-pre", "1");
    assert_eq!(
        SecurityRequestHook::try_handle_sync(&mut stream, &mut hdr_bad_ctx),
        None
    );
    let mut direct_h2_bad: Context = Context::default();
    direct_h2_bad
        .get_mut_request()
        .set_version(HttpVersion::Http2)
        .set_path("/../secret".to_owned());
    let direct_h2_hook: SecurityRequestHook =
        SecurityRequestHook::new(&mut stream, &mut direct_h2_bad).await;
    assert_eq!(
        direct_h2_hook.handle(&mut stream, &mut direct_h2_bad).await,
        Status::Reject
    );
    let mut direct_hdr_bad: Context = Context::default();
    direct_hdr_bad
        .get_mut_request()
        .set_path("/../secret".to_owned());
    direct_hdr_bad.get_mut_response().set_header("x-pre", "1");
    let direct_hdr_hook: SecurityRequestHook =
        SecurityRequestHook::new(&mut stream, &mut direct_hdr_bad).await;
    assert_eq!(
        direct_hdr_hook
            .handle(&mut stream, &mut direct_hdr_bad)
            .await,
        Status::Reject
    );
    let sec_ref: &SecurityPlugin = SecurityPlugin::get().unwrap();
    assert!(sec_ref.frozen_reject_wire(400).is_some());
    assert!(sec_ref.frozen_reject_wire(403).is_some());
    assert!(sec_ref.frozen_reject_wire(413).is_some());
    assert!(sec_ref.frozen_reject_wire(414).is_some());
    assert!(sec_ref.frozen_reject_wire(418).is_none());
    struct TeapotRule;
    impl SecurityRule for TeapotRule {
        fn inspect(&self, _: &Context) -> Result<(), SecurityViolation> {
            Err(SecurityViolation::Custom {
                status_code: 418,
                message: "teapot".to_owned(),
            })
        }
    }
    let custom_sec: SecurityPlugin =
        SecurityPlugin::new(SecurityConfig::default(), vec![Arc::new(TeapotRule)]);
    let mut custom_sync_ctx: Context = Context::default();
    assert_eq!(
        custom_sec.handle_request_sync_with(&mut custom_sync_ctx),
        None
    );
    assert_eq!(
        custom_sec
            .handle_request_async_with(&mut stream, &mut custom_sync_ctx)
            .await,
        Status::Reject
    );
    let mut custom_async_ctx: Context = Context::default();
    assert_eq!(
        custom_sec
            .handle_request_async_with(&mut stream, &mut custom_async_ctx)
            .await,
        Status::Reject
    );
    let resp_hook: SecurityResponseHook = SecurityResponseHook::new(&mut stream, &mut ok_ctx).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut ok_ctx).await,
        Status::Continue
    );
    drop(stream);
    drop(client);
}

#[test]
fn test_security_double_encoded_traversal() {
    assert!(SecurityPlugin::has_path_traversal("/%252e%252e/etc/passwd"));
    assert!(SecurityPlugin::has_path_traversal("/%252E%252E/secret"));
    assert!(SecurityPlugin::has_path_traversal("/.%252e/secret"));
    assert!(SecurityPlugin::has_path_traversal("/%252e./secret"));
    assert!(SecurityPlugin::has_path_traversal("/%255cwin.ini"));
    assert!(SecurityPlugin::has_path_traversal("/%255Cwin.ini"));
    assert!(SecurityPlugin::has_path_traversal("/file%2500.txt"));
    assert!(!SecurityPlugin::has_path_traversal("/safe%2520path"));
    assert!(!SecurityPlugin::has_path_traversal("/safe%25"));
    assert!(!SecurityPlugin::has_path_traversal("/safe%252e"));
    assert!(!SecurityPlugin::has_path_traversal("/.%25"));
    assert!(!SecurityPlugin::has_path_traversal("/.%2520"));
    assert!(!SecurityPlugin::has_path_traversal("/.%252x"));
    assert!(!SecurityPlugin::has_path_traversal("/.%352e"));
    assert!(!SecurityPlugin::has_path_traversal("/.%242e"));
    assert!(!SecurityPlugin::has_path_traversal("/.%253e"));
}

#[test]
fn test_security_large_host_allowlist_and_csrf_exempt_hash_sets() {
    let long_host: String = format!("{}.example.test", "a".repeat(130));
    let long_host_upper: String = format!("{}.EXAMPLE.TEST", "A".repeat(130));
    let mut cfg: SecurityConfig = SecurityConfig::default();
    cfg.get_mut_guard().set_allowed_hosts(vec![
        "h1.example.test".to_owned(),
        "h2.example.test".to_owned(),
        "h3.example.test".to_owned(),
        "h4.example.test".to_owned(),
        "h5.example.test".to_owned(),
        long_host.clone(),
    ]);
    let mut csrf_cfg: CsrfConfig = CsrfConfig::enabled(b"hash-set-secret".to_vec());
    csrf_cfg.set_exempt_paths(vec![
        "/hook1".to_owned(),
        "/hook2".to_owned(),
        "/hook3".to_owned(),
        "/hook4".to_owned(),
        "/hook5".to_owned(),
    ]);
    cfg.set_csrf(csrf_cfg);
    let plugin: SecurityPlugin = SecurityPlugin::new(cfg, Vec::new());
    for (host, path, expected_ok) in [
        ("h3.example.test", "/hook1", true),
        ("H4.Example.Test", "/hook2", true),
        (long_host_upper.as_str(), "/hook3", true),
        ("evil.example.test", "/hook1", false),
        ("h1.example.test", "/protected", false),
    ] {
        let mut ctx: Context = Context::default();
        ctx.get_mut_request().set_method(Method::Post);
        ctx.get_mut_request().set_path(path.to_owned());
        ctx.get_mut_request()
            .get_mut_headers()
            .insert(HOST.to_owned(), VecDeque::from([host.to_owned()]));
        assert_eq!(plugin.inspect_request(&ctx).is_ok(), expected_ok);
    }

    assert!(!has_ctl_bytes_simd(b"0123456789abcdef0123"));
    assert!(has_ctl_bytes_simd(b"012345678\x01abcdef0123"));
    assert!(has_ctl_bytes_simd(b"012345678\x7fabcdef0123"));

    let mut large_ctx: Context = Context::default();
    for idx in 0..20usize {
        large_ctx.set_attribute(format!("k{idx}"), "v".to_owned());
    }
    assert!(take_security_reject_pending(&mut large_ctx).is_none());
    store_security_reject_pending(&mut large_ctx, None);
    store_security_reject_pending(&mut large_ctx, None);
    assert!(take_security_reject_pending(&mut large_ctx).is_some());
    assert!(take_security_reject_pending(&mut large_ctx).is_none());

    let mut large_req: Request = Request::default();
    for idx in 0..20usize {
        let _: Option<VecDeque<String>> = large_req
            .get_mut_headers()
            .insert(format!("x-h-{idx}"), VecDeque::from(["1".to_owned()]));
    }
    let _: Option<VecDeque<String>> = large_req
        .get_mut_headers()
        .insert(HOST.to_owned(), VecDeque::from(["a.example".to_owned()]));
    let _: Option<VecDeque<String>> = large_req
        .get_mut_headers()
        .insert(COOKIE.to_owned(), VecDeque::from(["c=1".to_owned()]));
    let _: Option<VecDeque<String>> = large_req
        .get_mut_headers()
        .insert("x-csrf-token".to_owned(), VecDeque::from(["t1".to_owned()]));
    let s_both: ScannedSecurityHeaders<'_> =
        scan_security_headers(&large_req, true, true, "x-csrf-token");
    assert_eq!(s_both.host, Some("a.example"));
    assert_eq!(s_both.cookie, Some("c=1"));
    assert_eq!(s_both.csrf_header, Some("t1"));
    let s_none: ScannedSecurityHeaders<'_> =
        scan_security_headers(&large_req, false, false, "x-csrf-token");
    assert_eq!(s_none.host, None);

    let mut small_scan_req: Request = Request::default();
    let _: Option<VecDeque<String>> = small_scan_req
        .get_mut_headers()
        .insert("x-4b".to_owned(), VecDeque::from(["v".to_owned()]));
    let _: Option<VecDeque<String>> = small_scan_req
        .get_mut_headers()
        .insert("accept".to_owned(), VecDeque::from(["v".to_owned()]));
    let _: Option<VecDeque<String>> = small_scan_req
        .get_mut_headers()
        .insert("x-other-csrf".to_owned(), VecDeque::from(["v".to_owned()]));
    let _: Option<VecDeque<String>> = small_scan_req
        .get_mut_headers()
        .insert(HOST.to_owned(), VecDeque::from(["a.example".to_owned()]));
    let _: Option<VecDeque<String>> = small_scan_req
        .get_mut_headers()
        .insert(COOKIE.to_owned(), VecDeque::from(["c=1".to_owned()]));
    let _: Option<VecDeque<String>> = small_scan_req
        .get_mut_headers()
        .insert("x-csrf-token".to_owned(), VecDeque::from(["t1".to_owned()]));
    let s_csrf_only: ScannedSecurityHeaders<'_> =
        scan_security_headers(&small_scan_req, false, true, "x-csrf-token");
    assert_eq!(s_csrf_only.host, None);
    assert_eq!(s_csrf_only.cookie, Some("c=1"));
    assert_eq!(s_csrf_only.csrf_header, Some("t1"));
    let s_host_only: ScannedSecurityHeaders<'_> =
        scan_security_headers(&small_scan_req, true, false, "x-csrf-token");
    assert_eq!(s_host_only.host, Some("a.example"));
    assert_eq!(s_host_only.cookie, None);

    let mut csrf_only_cfg: SecurityConfig = SecurityConfig::default();
    csrf_only_cfg.set_csrf(CsrfConfig::enabled(b"csrf-only-secret".to_vec()));
    let csrf_only_plugin: SecurityPlugin = SecurityPlugin::new(csrf_only_cfg, Vec::new());
    let mut csrf_only_ctx: Context = Context::default();
    csrf_only_ctx.get_mut_request().set_method(Method::Post);
    csrf_only_ctx
        .get_mut_request()
        .set_path("/submit".to_owned());
    assert!(csrf_only_plugin.inspect_request(&csrf_only_ctx).is_err());

    let mut large_resp_hdrs: ResponseHeaders = ResponseHeaders::default();
    for idx in 0..20usize {
        let _: Option<VecDeque<String>> =
            large_resp_hdrs.insert(format!("x-r-{idx}"), VecDeque::from(["1".to_owned()]));
    }
    assert!(!resp_headers_contains_key(&large_resp_hdrs, "x-missing"));
    assert!(resp_headers_contains_key(&large_resp_hdrs, "x-r-5"));

    let mut edge_cfg: SecurityConfig = SecurityConfig::default();
    edge_cfg
        .get_mut_guard()
        .set_allowed_hosts(vec![String::new(), "api.example.test".to_owned()]);
    let mut edge_csrf: CsrfConfig = CsrfConfig::enabled(b"edge-secret".to_vec());
    edge_csrf.set_exempt_paths(vec!["/".to_owned(), "/hook".to_owned()]);
    edge_cfg.set_csrf(edge_csrf);
    let edge_plugin: SecurityPlugin = SecurityPlugin::new(edge_cfg, Vec::new());

    for (host, path, expected_ok) in [
        ("", "/", true),
        ("a", "/", false),
        ("very-very-long-host.example.test", "/", false),
        ("zpi.example.test", "/", false),
        ("api.example.test", "/hook", true),
        ("api.example.test", "/z", false),
        ("api.example.test", "/xook", false),
        ("api.example.test", "/h_no", false),
        ("api.example.test", "/very/long/path", false),
    ] {
        let mut ctx: Context = Context::default();
        ctx.get_mut_request().set_method(Method::Post);
        ctx.get_mut_request().set_path(path.to_owned());
        let _: Option<VecDeque<String>> = ctx
            .get_mut_request()
            .get_mut_headers()
            .insert(HOST.to_owned(), VecDeque::from([host.to_owned()]));
        assert_eq!(edge_plugin.inspect_request(&ctx).is_ok(), expected_ok);
    }

    let mut large_resp: Response = Response::default();
    for i in 0..20usize {
        let _: &mut Response = large_resp.set_header(format!("x-pad-{i}"), "1");
    }
    let _: &mut Response = large_resp.set_header(X_POWERED_BY, "legacy");
    assert!(resp_headers_contains_key(
        large_resp.get_headers(),
        "x-pad-5"
    ));
    assert!(!resp_headers_contains_key(
        large_resp.get_headers(),
        "x-nope"
    ));
    edge_plugin.apply_headers(&mut large_resp);
    assert!(!large_resp.get_headers().contains_key(X_POWERED_BY));
    edge_plugin.apply_headers(&mut large_resp);

    let mut keep_xpb_cfg: SecurityConfig = SecurityConfig::default();
    let _: &mut SecurityHeadersConfig = keep_xpb_cfg.get_mut_headers().set_remove_powered_by(false);
    let keep_xpb_plugin: SecurityPlugin = SecurityPlugin::new(keep_xpb_cfg, Vec::new());
    let mut large_resp2: Response = Response::default();
    for i in 0..20usize {
        let _: &mut Response = large_resp2.set_header(format!("x-pad-{i}"), "1");
    }
    let _: &mut Response = large_resp2.set_header(X_POWERED_BY, "keep-me");
    keep_xpb_plugin.apply_headers(&mut large_resp2);
    assert!(large_resp2.get_headers().contains_key(X_POWERED_BY));

    let mut single_hdr_cfg: SecurityConfig = SecurityConfig::default();
    let _: &mut SecurityHeadersConfig = single_hdr_cfg
        .get_mut_headers()
        .set_hsts(None)
        .set_content_security_policy(None)
        .set_x_frame_options(None)
        .set_referrer_policy(None)
        .set_permissions_policy(None)
        .set_coop(None)
        .set_coep(None)
        .set_corp(None)
        .set_x_content_type_options(Some("nosniff".to_owned()));
    let single_hdr_plugin: SecurityPlugin = SecurityPlugin::new(single_hdr_cfg, Vec::new());
    let mut single_resp: Response = Response::default();
    single_hdr_plugin.ensure_response_headers(&mut single_resp);
    let _: &mut Response = single_resp.set_header("x-same-len12", "v");
    assert!(!resp_headers_contains_key(
        single_resp.get_headers(),
        X_POWERED_BY
    ));
    single_hdr_plugin.ensure_response_headers(&mut single_resp);
    single_hdr_plugin.apply_headers(&mut single_resp);
    assert!(
        single_resp
            .get_headers()
            .contains_key(X_CONTENT_TYPE_OPTIONS)
    );

    assert_eq!(find_semicolon_simd(b"abc;defghij"), 3);
    assert_eq!(find_semicolon_simd(b"abcdefghij;k"), 10);
    assert_eq!(find_semicolon_simd(b"abcdefghijk"), 11);
    assert!(has_ctl_bytes_simd(b"abc\x01defghi"));
    assert!(has_ctl_bytes_simd(b"abcdefghi\x01k"));
    assert!(!has_ctl_bytes_simd(b"abcdefghij"));

    assert_eq!(
        find_cookie_value("csrf=\u{00a0}tok\u{00a0}", "csrf", true),
        Some("tok")
    );
    assert_eq!(
        find_cookie_value("csrf=tok\u{00a0}", "csrf", true),
        Some("tok")
    );
    assert_eq!(
        find_cookie_value("csrf=\u{00e9}tok", "csrf", true),
        Some("\u{00e9}tok")
    );
    assert_eq!(
        find_cookie_value("csrf\u{00a0}=tok", "csrf", true),
        Some("tok")
    );
    assert_eq!(find_cookie_value("csrf\u{00a0}=\x01", "csrf", true), None);
    assert_eq!(find_cookie_value("csrf\u{00a0}x=tok", "csrf", true), None);
    assert_eq!(find_cookie_value("csrf\u{00a0}noeq", "csrf", true), None);
    assert_eq!(
        find_cookie_value("\u{00a0}csrf=tok", "csrf", true),
        Some("tok")
    );
    assert_eq!(find_cookie_value("\u{00a0}csrf=\x01", "csrf", true), None);
    assert_eq!(find_cookie_value("\u{00a0}other=tok", "csrf", true), None);
    assert_eq!(find_cookie_value("\u{00a0}noeq", "csrf", true), None);

    let mut small_resp_hdrs: ResponseHeaders = ResponseHeaders::default();
    small_resp_hdrs.insert("x-hit".to_owned(), VecDeque::from(["1".to_owned()]));
    assert!(resp_headers_contains_key(&small_resp_hdrs, "x-hit"));

    assert!(SecurityPlugin::constant_time_eq(
        b"0123456789",
        b"0123456789"
    ));
    assert!(!SecurityPlugin::constant_time_eq(
        b"0123456789",
        b"012345678X"
    ));
    assert!(SecurityPlugin::constant_time_eq(b"abc", b"abc"));
    assert!(!SecurityPlugin::constant_time_eq(b"abc", b"abd"));

    assert!(!SecurityPlugin::has_path_traversal(
        "/aaaaaaaaaaaa.txt/bbbbbbbbbbbbbbbb"
    ));
    assert!(SecurityPlugin::has_path_traversal(
        "/aaaaaaaaaaaa../bbbbbbbbbbbbbbbb"
    ));
    assert!(!SecurityPlugin::has_path_traversal(
        "/aaaaaaaaaaaaaaaa/bbbbbbbbbbbb.txt"
    ));
    assert!(SecurityPlugin::has_path_traversal(
        "/aaaaaaaaaaaaaaaa/bbbbbbbbbbbb.."
    ));

    let long_exempt: String = format!("/{}", "e".repeat(70));
    let mut long_csrf_cfg: SecurityConfig = SecurityConfig::default();
    let mut long_csrf: CsrfConfig = CsrfConfig::enabled(b"long-exempt-secret".to_vec());
    long_csrf.set_exempt_paths(vec![long_exempt.clone()]);
    long_csrf_cfg.set_csrf(long_csrf);
    long_csrf_cfg
        .get_mut_guard()
        .set_allowed_hosts(vec!["api.example.test".to_owned()]);
    let long_csrf_plugin: SecurityPlugin = SecurityPlugin::new(long_csrf_cfg, Vec::new());
    let mut long_exempt_ctx: Context = Context::default();
    long_exempt_ctx.get_mut_request().set_method(Method::Post);
    long_exempt_ctx.get_mut_request().set_path(long_exempt);
    long_exempt_ctx.get_mut_request().get_mut_headers().insert(
        HOST.to_owned(),
        VecDeque::from(["API.EXAMPLE.TEST".to_owned()]),
    );
    assert!(long_csrf_plugin.inspect_request(&long_exempt_ctx).is_ok());

    let mut small_order_req1: Request = Request::default();
    small_order_req1
        .get_mut_headers()
        .insert(HOST.to_owned(), VecDeque::from(["h".to_owned()]));
    small_order_req1
        .get_mut_headers()
        .insert(COOKIE.to_owned(), VecDeque::from(["c=1".to_owned()]));
    small_order_req1
        .get_mut_headers()
        .insert("x-csrf-token".to_owned(), VecDeque::from(["t".to_owned()]));
    let s_all1: ScannedSecurityHeaders<'_> =
        scan_security_headers(&small_order_req1, true, true, "x-csrf-token");
    assert!(s_all1.host.is_some() && s_all1.cookie.is_some() && s_all1.csrf_header.is_some());
    let mut small_order_req2: Request = Request::default();
    small_order_req2
        .get_mut_headers()
        .insert("x-csrf-token".to_owned(), VecDeque::from(["t".to_owned()]));
    small_order_req2
        .get_mut_headers()
        .insert(COOKIE.to_owned(), VecDeque::from(["c=1".to_owned()]));
    small_order_req2
        .get_mut_headers()
        .insert(HOST.to_owned(), VecDeque::from(["h".to_owned()]));
    let s_all2: ScannedSecurityHeaders<'_> =
        scan_security_headers(&small_order_req2, true, true, "x-csrf-token");
    assert!(s_all2.host.is_some() && s_all2.cookie.is_some() && s_all2.csrf_header.is_some());
    let mut small_order_req3: Request = Request::default();
    small_order_req3
        .get_mut_headers()
        .insert(HOST.to_owned(), VecDeque::from(["h".to_owned()]));
    small_order_req3
        .get_mut_headers()
        .insert("x-csrf-token".to_owned(), VecDeque::from(["t".to_owned()]));
    small_order_req3
        .get_mut_headers()
        .insert(COOKIE.to_owned(), VecDeque::from(["c=1".to_owned()]));
    let s_all3: ScannedSecurityHeaders<'_> =
        scan_security_headers(&small_order_req3, true, true, "x-csrf-token");
    assert!(s_all3.host.is_some() && s_all3.cookie.is_some() && s_all3.csrf_header.is_some());

    let mut single_xpb_resp: Response = Response::default();
    single_hdr_plugin.ensure_response_headers(&mut single_xpb_resp);
    single_xpb_resp.set_header(X_POWERED_BY, "drop-me");
    single_hdr_plugin.ensure_response_headers(&mut single_xpb_resp);
    assert!(!single_xpb_resp.get_headers().contains_key(X_POWERED_BY));

    let mut large_ens_resp: Response = Response::default();
    for i in 0..20usize {
        large_ens_resp.set_header(format!("x-pad-{i}"), "1");
    }
    edge_plugin.ensure_response_headers(&mut large_ens_resp);
    large_ens_resp.set_header(X_POWERED_BY, "drop-large");
    edge_plugin.ensure_response_headers(&mut large_ens_resp);
    assert!(!large_ens_resp.get_headers().contains_key(X_POWERED_BY));
    edge_plugin.ensure_response_headers(&mut large_ens_resp);

    let mut large_keep_resp: Response = Response::default();
    for i in 0..20usize {
        large_keep_resp.set_header(format!("x-pad-{i}"), "1");
    }
    keep_xpb_plugin.ensure_response_headers(&mut large_keep_resp);
    large_keep_resp.set_header(X_POWERED_BY, "keep-large");
    keep_xpb_plugin.ensure_response_headers(&mut large_keep_resp);
    assert!(large_keep_resp.get_headers().contains_key(X_POWERED_BY));

    let mut large_single_resp: Response = Response::default();
    for i in 0..20usize {
        large_single_resp.set_header(format!("x-pad-{i}"), "1");
    }
    single_hdr_plugin.ensure_response_headers(&mut large_single_resp);
    single_hdr_plugin.ensure_response_headers(&mut large_single_resp);

    let mut host_miss_only: Request = Request::default();
    host_miss_only
        .get_mut_headers()
        .insert("x-4b".to_owned(), VecDeque::from(["v".to_owned()]));
    assert!(
        scan_security_headers(&host_miss_only, true, false, "x-csrf-token")
            .host
            .is_none()
    );
    let mut csrf_miss_only: Request = Request::default();
    csrf_miss_only
        .get_mut_headers()
        .insert("accept".to_owned(), VecDeque::from(["v".to_owned()]));
    csrf_miss_only
        .get_mut_headers()
        .insert("x-other-csrf".to_owned(), VecDeque::from(["v".to_owned()]));
    let sm_miss: ScannedSecurityHeaders<'_> =
        scan_security_headers(&csrf_miss_only, false, true, "x-csrf-token");
    assert!(sm_miss.cookie.is_none() && sm_miss.csrf_header.is_none());
    for pad in 0..6usize {
        for i in 0..8usize {
            let csrf_name: String = format!("x-csrf-t{i}");
            let mut order_req: Request = Request::default();
            for p in 0..pad {
                order_req
                    .get_mut_headers()
                    .insert(format!("x-p-{p}"), VecDeque::from(["1".to_owned()]));
            }
            order_req
                .get_mut_headers()
                .insert(COOKIE.to_owned(), VecDeque::from(["c=1".to_owned()]));
            order_req
                .get_mut_headers()
                .insert(csrf_name.clone(), VecDeque::from(["t".to_owned()]));
            let s_ord: ScannedSecurityHeaders<'_> =
                scan_security_headers(&order_req, false, true, &csrf_name);
            assert!(s_ord.cookie.is_some() && s_ord.csrf_header.is_some());
        }
    }

    let mut two_hdr_cfg: SecurityConfig = SecurityConfig::default();
    let _: &mut SecurityHeadersConfig = two_hdr_cfg
        .get_mut_headers()
        .set_remove_powered_by(false)
        .set_hsts(None)
        .set_content_security_policy(None)
        .set_referrer_policy(None)
        .set_permissions_policy(None)
        .set_coop(None)
        .set_coep(None)
        .set_corp(None)
        .set_x_content_type_options(Some("nosniff".to_owned()))
        .set_x_frame_options(Some("DENY".to_owned()));
    let two_hdr_plugin: SecurityPlugin = SecurityPlugin::new(two_hdr_cfg.clone(), Vec::new());
    let mut two_hdr_rm_cfg: SecurityConfig = two_hdr_cfg;
    let _: &mut SecurityHeadersConfig =
        two_hdr_rm_cfg.get_mut_headers().set_remove_powered_by(true);
    let two_hdr_rm_plugin: SecurityPlugin = SecurityPlugin::new(two_hdr_rm_cfg, Vec::new());
    for pad in 0..8usize {
        let mut sm_ens: Response = Response::default();
        for p in 0..pad {
            sm_ens.set_header(format!("x-pad-ord-{p}"), "1");
        }
        two_hdr_plugin.apply_headers(&mut sm_ens);
        two_hdr_plugin.ensure_response_headers(&mut sm_ens);
        two_hdr_rm_plugin.ensure_response_headers(&mut sm_ens);
    }
    let mut sm_same_len: Response = Response::default();
    let first_len: usize = two_hdr_plugin.compiled_headers[0].0.len();
    sm_same_len.set_header("z".repeat(first_len), "1");
    sm_same_len.set_header("x-other-hdr", "1");
    two_hdr_plugin.ensure_response_headers(&mut sm_same_len);

    let mut large_no_first: Response = Response::default();
    for i in 0..20usize {
        large_no_first.set_header(format!("x-nf-{i}"), "1");
    }
    edge_plugin.ensure_response_headers(&mut large_no_first);
    let mut large_first_only: Response = Response::default();
    for i in 0..20usize {
        large_first_only.set_header(format!("x-fo-{i}"), "1");
    }
    let first_hdr_name: String = edge_plugin.compiled_headers[0].0.to_owned();
    large_first_only.set_header(first_hdr_name, "1");
    edge_plugin.ensure_response_headers(&mut large_first_only);

    let mut large_exact_len: Response = Response::default();
    large_exact_len.get_mut_headers().reserve(32);
    edge_plugin.apply_headers(&mut large_exact_len);
    edge_plugin.ensure_response_headers(&mut large_exact_len);
}
