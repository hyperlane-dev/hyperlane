use super::*;

fn build_rt() -> Runtime {
    Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

async fn make_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        hyperlane::tokio::join!(TcpStream::connect(addr), listener.accept());
    let client: TcpStream = client_res.expect("connect");
    let (server, _): (TcpStream, SocketAddr) = accept_res.expect("accept");
    let stream: Stream = Stream::new(server, RequestConfig::default(), false);
    (stream, client)
}

fn make_ctx(method: Method, path: &str, body: &[u8], headers: &[(&str, &str)]) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_method(method);
    ctx.get_mut_request().set_path(path.to_owned());
    ctx.get_mut_request().set_body(body.to_vec());
    let req_headers: &mut RequestHeaders = ctx.get_mut_request().get_mut_headers();
    for (k, v) in headers {
        req_headers
            .entry((*k).to_owned())
            .or_default()
            .push_back((*v).to_owned());
    }
    ctx
}

#[test]
fn test_rfc9530_standard_vectors_and_constant_time_eq() {
    let empty_256: String = HttpDigestEngine::compute_header_value(b"", DigestAlgorithm::Sha256);
    assert_eq!(
        empty_256,
        "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:"
    );
    let abc_256: String = HttpDigestEngine::compute_header_value(b"abc", DigestAlgorithm::Sha256);
    assert_eq!(
        abc_256,
        "sha-256=:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=:"
    );
    let empty_512: String = HttpDigestEngine::compute_header_value(b"", DigestAlgorithm::Sha512);
    assert_eq!(
        empty_512,
        "sha-512=:z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==:"
    );
    let abc_512: String = HttpDigestEngine::compute_header_value(b"abc", DigestAlgorithm::Sha512);
    assert_eq!(
        abc_512,
        "sha-512=:3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkpkqJ0/BqDa6PCOj/uu9RU1EI2Q86A4qmslPpUyknw==:"
    );
    let dual: String = HttpDigestEngine::compute_dual_header_value(b"abc");
    assert_eq!(dual, format!("{abc_256}, {abc_512}"));
    assert_eq!(DigestAlgorithm::Sha256.as_str(), ALG_SHA256);
    assert_eq!(DigestAlgorithm::Sha512.as_str(), ALG_SHA512);
    assert_eq!(DigestAlgorithm::Sha256.digest_len(), SHA256_RAW_LEN);
    assert_eq!(DigestAlgorithm::Sha512.digest_len(), SHA512_RAW_LEN);
    assert_eq!(DigestAlgorithm::Sha256.base64_len(), SHA256_B64_LEN);
    assert_eq!(DigestAlgorithm::Sha512.base64_len(), SHA512_B64_LEN);
    assert_eq!(
        DigestAlgorithm::from_token("sha-256"),
        Some(DigestAlgorithm::Sha256)
    );
    assert_eq!(
        DigestAlgorithm::from_token("sha-512"),
        Some(DigestAlgorithm::Sha512)
    );
    assert_eq!(DigestAlgorithm::from_token("md5"), None);
    assert_eq!(DigestVerifyStatus::Verified.as_str(), "verified");
    assert_eq!(DigestVerifyStatus::Failed.as_str(), "failed");
    assert_eq!(DigestVerifyStatus::Missing.as_str(), "missing");
    assert_eq!(DigestVerifyStatus::Skipped.as_str(), "skipped");
    assert!(constant_time_eq(b"abcdef", b"abcdef"));
    assert!(!constant_time_eq(b"abcdef", b"abcdeg"));
    assert!(!constant_time_eq(b"abc", b"abcd"));
    assert_eq!(format_digest_header(b"abc", false, false), "");
}

#[test]
fn test_dictionary_parser_and_verification_edge_cases() {
    let valid_dual: String = HttpDigestEngine::compute_dual_header_value(b"hello world");
    let entries: Vec<DigestEntry> =
        HttpDigestEngine::parse_digest_header(&valid_dual).expect("parse dual");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].get_algorithm(), DigestAlgorithm::Sha256);
    assert_eq!(entries[1].get_algorithm(), DigestAlgorithm::Sha512);
    assert_eq!(
        HttpDigestEngine::verify_digest_header(&valid_dual, b"hello world"),
        Ok(DigestAlgorithm::Sha256)
    );
    let with_params_and_unknown: String = format!(
        "blake2b=:AAAA:, {} ;foo=bar",
        HttpDigestEngine::compute_header_value(b"payload", DigestAlgorithm::Sha512)
    );
    assert_eq!(
        HttpDigestEngine::verify_digest_header(&with_params_and_unknown, b"payload"),
        Ok(DigestAlgorithm::Sha512)
    );
    assert_eq!(
        HttpDigestEngine::parse_digest_header("   "),
        Err(HttpDigestError::MalformedDigest)
    );
    assert_eq!(
        HttpDigestEngine::parse_digest_header("sha-256"),
        Err(HttpDigestError::MalformedDigest)
    );
    assert_eq!(
        HttpDigestEngine::parse_digest_header("= :AAAA:"),
        Err(HttpDigestError::MalformedDigest)
    );
    assert_eq!(
        HttpDigestEngine::parse_digest_header("SHA-256=:AAAA:"),
        Err(HttpDigestError::MalformedDigest)
    );
    assert_eq!(
        HttpDigestEngine::parse_digest_header("sha!256=:AAAA:"),
        Err(HttpDigestError::MalformedDigest)
    );
    assert_eq!(
        HttpDigestEngine::parse_digest_header("*custom_key-1.2=:AAAA:"),
        Ok(Vec::new())
    );
    assert_eq!(
        HttpDigestEngine::parse_digest_header("sha-256=notcolon"),
        Err(HttpDigestError::MalformedDigest)
    );
    assert_eq!(
        HttpDigestEngine::parse_digest_header("sha-256=:not!base64:"),
        Err(HttpDigestError::MalformedDigest)
    );
    assert_eq!(
        HttpDigestEngine::parse_digest_header("sha-256=::"),
        Err(HttpDigestError::MalformedDigest)
    );
    assert_eq!(
        HttpDigestEngine::parse_digest_header("sha-256=:AAAA:"),
        Err(HttpDigestError::MalformedDigest)
    );
    let too_many: String = (0..17)
        .map(|i: usize| format!("k{i}=:AAAA:"))
        .collect::<Vec<String>>()
        .join(", ");
    assert_eq!(
        HttpDigestEngine::parse_digest_header(&too_many),
        Err(HttpDigestError::MalformedDigest)
    );
    assert_eq!(
        HttpDigestEngine::verify_digest_header("blake2b=:AAAA:", b"abc"),
        Err(HttpDigestError::MalformedDigest)
    );
    let wrong_256: String =
        HttpDigestEngine::compute_header_value(b"other", DigestAlgorithm::Sha256);
    assert_eq!(
        HttpDigestEngine::verify_digest_header(&wrong_256, b"abc"),
        Err(HttpDigestError::MalformedDigest)
    );
    let wrong_512: String =
        HttpDigestEngine::compute_header_value(b"other", DigestAlgorithm::Sha512);
    assert_eq!(
        HttpDigestEngine::verify_digest_header(&wrong_512, b"abc"),
        Err(HttpDigestError::MalformedDigest)
    );
}

#[test]
fn test_want_digest_preference_parsing_and_negotiation() {
    let p1: WantDigestPreferences = WantDigestPreferences::parse(
        "sha-512=10;q=1, sha-256=5, md5=9, badtoken, sha-256=abc, sha-256=11",
    );
    assert_eq!(p1.get_sha512(), Some(10));
    assert_eq!(p1.get_sha256(), Some(5));
    assert!(p1.has_any());
    assert_eq!(p1.preferred_algorithm(), Some(DigestAlgorithm::Sha512));
    let p_tie: WantDigestPreferences = WantDigestPreferences::parse("sha-256=7, sha-512=7");
    assert_eq!(p_tie.preferred_algorithm(), Some(DigestAlgorithm::Sha256));
    let p_zero: WantDigestPreferences = WantDigestPreferences::parse("sha-256=0, sha-512=0");
    assert!(p_zero.has_any());
    assert_eq!(p_zero.preferred_algorithm(), None);
    let p_only_512_pos: WantDigestPreferences = WantDigestPreferences::parse("sha-512=8");
    assert_eq!(
        p_only_512_pos.preferred_algorithm(),
        Some(DigestAlgorithm::Sha512)
    );
    let p_only_512: WantDigestPreferences = WantDigestPreferences::parse("sha-512=0");
    assert!(p_only_512.has_any());
    let p_empty: WantDigestPreferences = WantDigestPreferences::parse("");
    assert!(!p_empty.has_any());
    assert_eq!(p_empty.preferred_algorithm(), None);
    let overflow_members: String = (0..18)
        .map(|i: usize| format!("alg{i}=1"))
        .collect::<Vec<String>>()
        .join(", ");
    let p_capped: WantDigestPreferences = WantDigestPreferences::parse(&overflow_members);
    assert!(!p_capped.has_any());
}

#[test]
fn test_config_validation_and_error_display() {
    assert_eq!(
        HttpDigestEngine::new(HttpDigestConfig::default().with_max_body_bytes(0)).err(),
        Some(HttpDigestError::ZeroMaxBodyBytes)
    );
    assert_eq!(
        HttpDigestEngine::new(
            HttpDigestConfig::default()
                .with_max_body_bytes(10)
                .with_min_body_bytes(20)
        )
        .err(),
        Some(HttpDigestError::InvalidBodyBounds)
    );
    assert_eq!(
        HttpDigestEngine::new(HttpDigestConfig::default().with_exclude_path("no-slash")).err(),
        Some(HttpDigestError::InvalidPath("no-slash".to_owned()))
    );
    assert_eq!(
        HttpDigestEngine::new(HttpDigestConfig::default().with_exclude_prefix("bad-prefix")).err(),
        Some(HttpDigestError::InvalidPath("bad-prefix".to_owned()))
    );
    assert_eq!(
        HttpDigestEngine::new(
            HttpDigestConfig::default()
                .with_request_policy(RequestDigestPolicy::RequirePrefixes(vec!["bad".to_owned()]))
        )
        .err(),
        Some(HttpDigestError::InvalidPath("bad".to_owned()))
    );
    assert!(
        HttpDigestError::InvalidPath("x".to_owned())
            .to_string()
            .contains("x")
    );
    assert!(!HttpDigestError::InvalidBodyBounds.to_string().is_empty());
    assert!(!HttpDigestError::ZeroMaxBodyBytes.to_string().is_empty());
    assert!(!HttpDigestError::MalformedDigest.to_string().is_empty());
    assert!(!HttpDigestError::AlreadyInitialized.to_string().is_empty());
    let root_prefix_engine: HttpDigestEngine = HttpDigestEngine::new(
        HttpDigestConfig::default()
            .with_exclude_prefix("/")
            .with_exclude_path("/health")
            .with_exclude_method(Method::Options),
    )
    .expect("root prefix");
    assert!(root_prefix_engine.is_path_excluded("/anything"));
    assert!(root_prefix_engine.is_path_excluded("/health"));
    assert!(root_prefix_engine.is_method_excluded(&Method::Options));
    assert!(!root_prefix_engine.is_method_excluded(&Method::Get));
}

#[test]
fn test_request_verification_policies_headers_and_monitor_mode() {
    let body: &[u8] = b"{\"order\":42}";
    let valid_cd: String = HttpDigestEngine::compute_header_value(body, DigestAlgorithm::Sha256);
    let valid_rd: String = HttpDigestEngine::compute_header_value(body, DigestAlgorithm::Sha512);
    let eng_default: HttpDigestEngine = HttpDigestEngine::new(
        HttpDigestConfig::default()
            .with_max_body_bytes(64)
            .with_exclude_path("/healthz")
            .with_exclude_prefix("/public/")
            .with_exclude_method(Method::Options),
    )
    .expect("default engine");
    let mut ctx_ex_path: Context = make_ctx(Method::Post, "/healthz", body, &[]);
    assert!(eng_default.verify_request(&mut ctx_ex_path));
    assert_eq!(
        HttpDigestPlugin::get_report(&ctx_ex_path)
            .unwrap()
            .get_status(),
        DigestVerifyStatus::Skipped
    );
    let mut ctx_ex_prefix: Context = make_ctx(Method::Post, "/public/file", body, &[]);
    assert!(eng_default.verify_request(&mut ctx_ex_prefix));
    let mut ctx_ex_method: Context = make_ctx(Method::Options, "/api/orders", body, &[]);
    assert!(eng_default.verify_request(&mut ctx_ex_method));
    let big_body: Vec<u8> = vec![b'x'; 128];
    let mut ctx_big: Context = make_ctx(Method::Post, "/api/orders", &big_body, &[]);
    assert!(eng_default.verify_request(&mut ctx_big));
    let mut ctx_get_no_hdr: Context = make_ctx(Method::Get, "/api/orders", b"", &[]);
    assert!(eng_default.verify_request(&mut ctx_get_no_hdr));
    let mut ctx_post_missing: Context = make_ctx(Method::Post, "/api/orders", body, &[]);
    assert!(!eng_default.verify_request(&mut ctx_post_missing));
    assert_eq!(
        HttpDigestPlugin::get_report(&ctx_post_missing)
            .unwrap()
            .get_status(),
        DigestVerifyStatus::Missing
    );
    let mut ctx_post_ok: Context = make_ctx(
        Method::Post,
        "/api/orders",
        body,
        &[(HEADER_CONTENT_DIGEST, valid_cd.as_str())],
    );
    assert!(eng_default.verify_request(&mut ctx_post_ok));
    let rep_ok: HttpDigestReport = HttpDigestPlugin::get_report(&ctx_post_ok).unwrap();
    assert_eq!(rep_ok.get_status(), DigestVerifyStatus::Verified);
    assert_eq!(rep_ok.get_algorithm(), Some(DigestAlgorithm::Sha256));
    assert_eq!(
        rep_ok.get_header_kind(),
        Some(DigestFieldKind::ContentDigest)
    );
    let mut ctx_repr_ok: Context = make_ctx(
        Method::Put,
        "/api/orders",
        body,
        &[(HEADER_REPR_DIGEST, valid_rd.as_str())],
    );
    assert!(eng_default.verify_request(&mut ctx_repr_ok));
    let rep_rd: HttpDigestReport = HttpDigestPlugin::get_report(&ctx_repr_ok).unwrap();
    assert_eq!(rep_rd.get_header_kind(), Some(DigestFieldKind::ReprDigest));
    let mut ctx_bad: Context = make_ctx(
        Method::Patch,
        "/api/orders",
        b"tampered",
        &[(HEADER_CONTENT_DIGEST, valid_cd.as_str())],
    );
    assert!(!eng_default.verify_request(&mut ctx_bad));
    assert_eq!(
        HttpDigestPlugin::get_report(&ctx_bad).unwrap().get_status(),
        DigestVerifyStatus::Failed
    );
    let snap: HttpDigestMetricsSnapshot = eng_default.metrics();
    assert_eq!(snap.get_verified(), 2);
    assert_eq!(snap.get_failed(), 1);
    assert_eq!(snap.get_missing_rejected(), 1);
    assert_eq!(snap.get_skipped(), 5);
    assert_eq!(snap.get_monitored(), 0);
    eng_default.reset_metrics();
    assert_eq!(eng_default.metrics(), HttpDigestMetricsSnapshot::default());
    let eng_cd_only: HttpDigestEngine = HttpDigestEngine::new(
        HttpDigestConfig::default()
            .with_verify_header(DigestFieldKind::ContentDigest)
            .with_request_policy(RequestDigestPolicy::VerifyIfPresent),
    )
    .expect("cd only");
    let mut ctx_rd_ignored: Context = make_ctx(
        Method::Post,
        "/api/a",
        body,
        &[(HEADER_REPR_DIGEST, valid_rd.as_str())],
    );
    assert!(eng_cd_only.verify_request(&mut ctx_rd_ignored));
    let mut ctx_cd_hit: Context = make_ctx(
        Method::Post,
        "/api/a",
        body,
        &[(HEADER_CONTENT_DIGEST, valid_cd.as_str())],
    );
    assert!(eng_cd_only.verify_request(&mut ctx_cd_hit));
    let eng_rd_only: HttpDigestEngine = HttpDigestEngine::new(
        HttpDigestConfig::default()
            .with_verify_header(DigestFieldKind::ReprDigest)
            .with_request_policy(RequestDigestPolicy::RequireAll),
    )
    .expect("rd only");
    let mut ctx_rd_hit: Context = make_ctx(
        Method::Get,
        "/api/a",
        body,
        &[(HEADER_REPR_DIGEST, valid_rd.as_str())],
    );
    assert!(eng_rd_only.verify_request(&mut ctx_rd_hit));
    let mut ctx_rd_miss: Context = make_ctx(Method::Get, "/api/a", body, &[]);
    assert!(!eng_rd_only.verify_request(&mut ctx_rd_miss));
    let eng_prefixes: HttpDigestEngine = HttpDigestEngine::new(
        HttpDigestConfig::default()
            .with_request_policy(RequestDigestPolicy::RequirePrefixes(vec![
                "/secure/".to_owned(),
            ]))
            .with_mode(DigestMode::Monitor)
            .with_failure_action(DigestFailureAction::Monitor),
    )
    .expect("prefixes monitor");
    let mut ctx_sec_miss: Context = make_ctx(Method::Get, "/secure/items", body, &[]);
    assert!(eng_prefixes.verify_request(&mut ctx_sec_miss));
    let mut ctx_sec_bad: Context = make_ctx(
        Method::Get,
        "/secure",
        b"wrong",
        &[(HEADER_CONTENT_DIGEST, valid_cd.as_str())],
    );
    assert!(eng_prefixes.verify_request(&mut ctx_sec_bad));
    let mut ctx_non_sec: Context = make_ctx(Method::Get, "/securex", body, &[]);
    assert!(eng_prefixes.verify_request(&mut ctx_non_sec));
    assert_eq!(eng_prefixes.metrics().get_monitored(), 2);
    let eng_action_monitor: HttpDigestEngine = HttpDigestEngine::new(
        HttpDigestConfig::default()
            .with_mode(DigestMode::Enforce)
            .with_failure_action(DigestFailureAction::Monitor),
    )
    .expect("action monitor");
    let mut ctx_del_miss: Context = make_ctx(Method::Delete, "/api/1", b"", &[]);
    assert!(eng_action_monitor.verify_request(&mut ctx_del_miss));
    assert_eq!(eng_action_monitor.metrics().get_monitored(), 1);
}

#[test]
fn test_response_signing_negotiation_bounds_and_overwrite() {
    let eng_disabled: HttpDigestEngine = HttpDigestEngine::new(
        HttpDigestConfig::default().with_response_signing(ResponseSigningPolicy::Disabled),
    )
    .expect("disabled");
    let mut ctx_dis: Context = make_ctx(Method::Get, "/a", b"", &[]);
    ctx_dis.get_mut_response().set_body(b"hello");
    assert_eq!(eng_disabled.sign_response(&mut ctx_dis), 0);
    let eng_sha256: HttpDigestEngine = HttpDigestEngine::new(
        HttpDigestConfig::default()
            .with_exclude_path("/skip")
            .with_min_body_bytes(3)
            .with_max_body_bytes(32)
            .with_response_signing(ResponseSigningPolicy::Sha256),
    )
    .expect("sha256");
    let mut ctx_ex: Context = make_ctx(Method::Get, "/skip", b"", &[]);
    ctx_ex.get_mut_response().set_body(b"hello");
    assert_eq!(eng_sha256.sign_response(&mut ctx_ex), 0);
    let mut ctx_small: Context = make_ctx(Method::Get, "/a", b"", &[]);
    ctx_small.get_mut_response().set_body(b"hi");
    assert_eq!(eng_sha256.sign_response(&mut ctx_small), 0);
    let mut ctx_large: Context = make_ctx(Method::Get, "/a", b"", &[]);
    ctx_large.get_mut_response().set_body(vec![b'z'; 64]);
    assert_eq!(eng_sha256.sign_response(&mut ctx_large), 0);
    let mut ctx_ok: Context = make_ctx(Method::Get, "/a", b"", &[]);
    ctx_ok.get_mut_response().set_body(b"abc");
    assert_eq!(eng_sha256.sign_response(&mut ctx_ok), 1);
    assert_eq!(
        ctx_ok
            .get_response()
            .try_get_header_front(HEADER_CONTENT_DIGEST),
        Some(HttpDigestEngine::compute_header_value(
            b"abc",
            DigestAlgorithm::Sha256
        ))
    );
    assert_eq!(eng_sha256.sign_response(&mut ctx_ok), 0);
    let mut ctx_want_512: Context = make_ctx(
        Method::Get,
        "/a",
        b"",
        &[
            (HEADER_WANT_CONTENT_DIGEST, "sha-256=2"),
            (HEADER_WANT_CONTENT_DIGEST, "sha-512=10"),
        ],
    );
    ctx_want_512.get_mut_response().set_body(b"abc");
    assert_eq!(eng_sha256.sign_response(&mut ctx_want_512), 1);
    assert_eq!(
        ctx_want_512
            .get_response()
            .try_get_header_front(HEADER_CONTENT_DIGEST),
        Some(HttpDigestEngine::compute_header_value(
            b"abc",
            DigestAlgorithm::Sha512
        ))
    );
    let mut ctx_want_zero: Context = make_ctx(
        Method::Get,
        "/a",
        b"",
        &[(HEADER_WANT_CONTENT_DIGEST, "sha-256=0, sha-512=0")],
    );
    ctx_want_zero.get_mut_response().set_body(b"abc");
    assert_eq!(eng_sha256.sign_response(&mut ctx_want_zero), 0);
    let eng_512_repr: HttpDigestEngine = HttpDigestEngine::new(
        HttpDigestConfig::default()
            .with_response_signing(ResponseSigningPolicy::Sha512)
            .with_sign_header(DigestFieldKind::ReprDigest)
            .with_overwrite_existing(true),
    )
    .expect("sha512 repr");
    let mut ctx_repr: Context = make_ctx(Method::Get, "/r", b"", &[]);
    ctx_repr
        .get_mut_response()
        .set_header(HEADER_REPR_DIGEST, "sha-256=:old:")
        .set_body(b"abc");
    assert_eq!(eng_512_repr.sign_response(&mut ctx_repr), 1);
    assert_eq!(
        ctx_repr
            .get_response()
            .try_get_header_front(HEADER_REPR_DIGEST),
        Some(HttpDigestEngine::compute_header_value(
            b"abc",
            DigestAlgorithm::Sha512
        ))
    );
    let eng_both: HttpDigestEngine = HttpDigestEngine::new(
        HttpDigestConfig::default()
            .with_response_signing(ResponseSigningPolicy::Both)
            .with_sign_header(DigestFieldKind::Both),
    )
    .expect("both");
    let mut ctx_both: Context = make_ctx(
        Method::Get,
        "/b",
        b"",
        &[(HEADER_WANT_REPR_DIGEST, "sha-256=8")],
    );
    ctx_both.get_mut_response().set_body(b"abc");
    assert_eq!(eng_both.sign_response(&mut ctx_both), 2);
    assert_eq!(
        ctx_both
            .get_response()
            .try_get_header_front(HEADER_CONTENT_DIGEST),
        Some(HttpDigestEngine::compute_dual_header_value(b"abc"))
    );
    assert_eq!(
        ctx_both
            .get_response()
            .try_get_header_front(HEADER_REPR_DIGEST),
        Some(HttpDigestEngine::compute_header_value(
            b"abc",
            DigestAlgorithm::Sha256
        ))
    );
    let eng_neg: HttpDigestEngine = HttpDigestEngine::new(
        HttpDigestConfig::default().with_response_signing(ResponseSigningPolicy::NegotiateOnly),
    )
    .expect("negotiate only");
    let mut ctx_neg_none: Context = make_ctx(Method::Get, "/n", b"", &[]);
    ctx_neg_none.get_mut_response().set_body(b"abc");
    assert_eq!(eng_neg.sign_response(&mut ctx_neg_none), 0);
    let mut ctx_neg_want: Context = make_ctx(
        Method::Get,
        "/n",
        b"",
        &[(HEADER_WANT_CONTENT_DIGEST, "sha-256=5")],
    );
    ctx_neg_want.get_mut_response().set_body(b"abc");
    assert_eq!(eng_neg.sign_response(&mut ctx_neg_want), 1);
}

#[test]
fn test_wire_rejections_and_global_plugin_hooks_lifecycle() {
    let rt: Runtime = build_rt();
    rt.block_on(async {
        let (mut stream_uninit, _client_uninit): (Stream, TcpStream) = make_stream_pair().await;
        let mut ctx_uninit: Context = make_ctx(Method::Post, "/api/x", b"body", &[]);
        assert!(!HttpDigestPlugin::is_initialized());
        assert!(HttpDigestPlugin::engine().is_none());
        assert!(HttpDigestPlugin::metrics().is_none());
        assert_eq!(
            HttpDigestRequestHook::try_handle_sync(&mut stream_uninit, &mut ctx_uninit),
            Some(Status::Continue)
        );
        let req_hook_u: HttpDigestRequestHook =
            HttpDigestRequestHook::new(&mut stream_uninit, &mut ctx_uninit).await;
        assert_eq!(
            req_hook_u.handle(&mut stream_uninit, &mut ctx_uninit).await,
            Status::Continue
        );
        assert_eq!(
            HttpDigestResponseHook::try_handle_sync(&mut stream_uninit, &mut ctx_uninit),
            Some(Status::Continue)
        );
        let resp_hook_u: HttpDigestResponseHook =
            HttpDigestResponseHook::new(&mut stream_uninit, &mut ctx_uninit).await;
        assert_eq!(
            resp_hook_u
                .handle(&mut stream_uninit, &mut ctx_uninit)
                .await,
            Status::Continue
        );
        let eng_401: HttpDigestEngine = HttpDigestEngine::new(
            HttpDigestConfig::default().with_failure_action(DigestFailureAction::Reject401),
        )
        .expect("401 engine");
        let (mut stream_401, mut client_401): (Stream, TcpStream) = make_stream_pair().await;
        let mut ctx_401: Context = make_ctx(Method::Post, "/api/x", b"body", &[]);
        eng_401
            .send_rejection(&mut stream_401, &mut ctx_401)
            .await
            .expect("send 401");
        let mut buf_401: [u8; 512] = [0u8; 512];
        let n401: usize = client_401.read(&mut buf_401).await.expect("read 401");
        let wire_401: &str = from_utf8(&buf_401[..n401]).expect("utf8 401");
        assert!(wire_401.starts_with("HTTP/1.1 401 Unauthorized\r\n"));
        assert!(wire_401.contains("want-content-digest: sha-256=10, sha-512=5"));
        assert_eq!(
            ctx_401.get_response().get_status_code(),
            HttpStatus::Unauthorized.code()
        );
        let invalid_init_cfg: HttpDigestConfig = HttpDigestConfig::default().with_max_body_bytes(0);
        assert!(HttpDigestPlugin::init(invalid_init_cfg).is_err());
        let _installed: HttpDigestEngine =
            HttpDigestPlugin::init(HttpDigestConfig::default()).expect("init once");
        assert!(HttpDigestPlugin::is_initialized());
        assert!(HttpDigestPlugin::engine().is_some());
        assert_eq!(
            HttpDigestPlugin::init(HttpDigestConfig::default()).err(),
            Some(HttpDigestError::AlreadyInitialized)
        );
        let (mut stream_400, mut client_400): (Stream, TcpStream) = make_stream_pair().await;
        let mut ctx_400: Context = make_ctx(Method::Post, "/api/orders", b"payload", &[]);
        assert_eq!(
            HttpDigestRequestHook::try_handle_sync(&mut stream_400, &mut ctx_400),
            None
        );
        let req_hook: HttpDigestRequestHook =
            HttpDigestRequestHook::new(&mut stream_400, &mut ctx_400).await;
        assert_eq!(
            req_hook.handle(&mut stream_400, &mut ctx_400).await,
            Status::Reject
        );
        let mut buf_400: [u8; 512] = [0u8; 512];
        let n400: usize = client_400.read(&mut buf_400).await.expect("read 400");
        let wire_400: &str = from_utf8(&buf_400[..n400]).expect("utf8 400");
        assert!(wire_400.starts_with("HTTP/1.1 400 Bad Request\r\n"));
        assert!(wire_400.contains("invalid_digest"));
        let valid_hdr: String =
            HttpDigestEngine::compute_header_value(b"payload", DigestAlgorithm::Sha256);
        let mut ctx_pass: Context = make_ctx(
            Method::Post,
            "/api/orders",
            b"payload",
            &[(HEADER_CONTENT_DIGEST, valid_hdr.as_str())],
        );
        ctx_pass.get_mut_response().set_body(b"created");
        assert_eq!(
            HttpDigestRequestHook::try_handle_sync(&mut stream_400, &mut ctx_pass),
            Some(Status::Continue)
        );
        assert_eq!(
            HttpDigestResponseHook::try_handle_sync(&mut stream_400, &mut ctx_pass),
            Some(Status::Continue)
        );
        let resp_hook: HttpDigestResponseHook =
            HttpDigestResponseHook::new(&mut stream_400, &mut ctx_pass).await;
        assert_eq!(
            resp_hook.handle(&mut stream_400, &mut ctx_pass).await,
            Status::Continue
        );
        let global_snap: HttpDigestMetricsSnapshot = HttpDigestPlugin::metrics().expect("metrics");
        assert!(global_snap.get_verified() >= 1);
        assert!(global_snap.get_signed() >= 1);
    });
}

#[test]
fn wave9_http_digest_branch_and_simd_coverage() {
    let custom_purge: Method = Method::Unknown("PURGE".to_owned());
    let custom_lock: Method = Method::Unknown("LOCK".to_owned());
    let engine: HttpDigestEngine = HttpDigestEngine::new(
        HttpDigestConfig::default()
            .with_exclude_method(Method::Head)
            .with_exclude_method(Method::Connect)
            .with_exclude_method(Method::Trace)
            .with_exclude_method(custom_purge.clone())
            .with_overwrite_existing(false)
            .with_verify_header(DigestFieldKind::Both),
    )
    .expect("engine");
    assert!(engine.is_method_excluded(&Method::Head));
    assert!(engine.is_method_excluded(&Method::Connect));
    assert!(engine.is_method_excluded(&Method::Trace));
    assert!(engine.is_method_excluded(&custom_purge));
    assert!(!engine.is_method_excluded(&custom_lock));

    let body: &[u8] = b"wave9-body";
    let sha256_hdr: String = HttpDigestEngine::compute_header_value(body, DigestAlgorithm::Sha256);
    let sha512_hdr: String = HttpDigestEngine::compute_header_value(body, DigestAlgorithm::Sha512);

    let mut reuse_ctx: Context = make_ctx(
        Method::Post,
        "/api/v1",
        body,
        &[(HEADER_REPR_DIGEST, sha256_hdr.as_str())],
    );
    assert!(engine.verify_request(&mut reuse_ctx));
    assert!(engine.verify_request(&mut reuse_ctx));

    let mut sha512_ctx: Context = make_ctx(
        Method::Post,
        "/api/v1",
        body,
        &[(HEADER_CONTENT_DIGEST, sha512_hdr.as_str())],
    );
    assert!(engine.verify_request(&mut sha512_ctx));

    let mut bad_rd_ctx: Context = make_ctx(
        Method::Post,
        "/api/v1",
        body,
        &[(
            HEADER_REPR_DIGEST,
            "sha-256=:!7DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:",
        )],
    );
    assert!(!engine.verify_request(&mut bad_rd_ctx));

    assert_eq!(
        HttpDigestEngine::verify_digest_header("", body),
        Err(HttpDigestError::MalformedDigest)
    );
    let too_many: String = (0..17)
        .map(|_: usize| "unknown=:AAAA:")
        .collect::<Vec<&str>>()
        .join(", ");
    assert_eq!(
        HttpDigestEngine::verify_digest_header(&too_many, body),
        Err(HttpDigestError::MalformedDigest)
    );
    let dup_256: String = format!("{sha256_hdr}, {sha256_hdr}");
    assert_eq!(
        HttpDigestEngine::verify_digest_header(&dup_256, body),
        Ok(DigestAlgorithm::Sha256)
    );
    let dup_512: String = format!("{sha512_hdr}, {sha512_hdr}");
    assert_eq!(
        HttpDigestEngine::verify_digest_header(&dup_512, body),
        Ok(DigestAlgorithm::Sha512)
    );

    let mut sign_other_ctx: Context = make_ctx(Method::Post, "/api/v1", body, &[]);
    sign_other_ctx
        .get_mut_response()
        .set_header("x-other", "1")
        .set_body(body);
    assert!(engine.sign_response(&mut sign_other_ctx) > 0);

    let mut sign_mixed_ctx: Context = make_ctx(Method::Post, "/api/v1", body, &[]);
    sign_mixed_ctx
        .get_mut_response()
        .set_header("Content-Digest", sha256_hdr.as_str())
        .set_body(body);
    assert_eq!(engine.sign_response(&mut sign_mixed_ctx), 0);

    let body_60: [u8; 60] = [b'A'; 60];
    let body_128: [u8; 128] = [b'B'; 128];
    let hdr_60: String = HttpDigestEngine::compute_header_value(&body_60, DigestAlgorithm::Sha256);
    assert_eq!(
        HttpDigestEngine::verify_digest_header(&hdr_60, &body_60),
        Ok(DigestAlgorithm::Sha256)
    );
    let hdr_128: String =
        HttpDigestEngine::compute_header_value(&body_128, DigestAlgorithm::Sha256);
    assert_eq!(
        HttpDigestEngine::verify_digest_header(&hdr_128, &body_128),
        Ok(DigestAlgorithm::Sha256)
    );
    let bad_canon_512: String = format!("sha-512=:{}!:", "A".repeat(87));
    assert_eq!(
        HttpDigestEngine::verify_digest_header(&bad_canon_512, body),
        Err(HttpDigestError::MalformedDigest)
    );
    let multi_256_512: String = format!("{sha256_hdr}, {sha512_hdr}");
    assert_eq!(
        HttpDigestEngine::verify_digest_header(&multi_256_512, body),
        Ok(DigestAlgorithm::Sha256)
    );
    let bad_256_len54_no_colon: String = format!("sha-256=:{}!", "A".repeat(44));
    assert_eq!(
        HttpDigestEngine::verify_digest_header(&bad_256_len54_no_colon, body),
        Err(HttpDigestError::MalformedDigest)
    );
    let bad_256_len54_prefix: String = format!("xxx-256=:{}:", "A".repeat(44));
    assert_eq!(
        HttpDigestEngine::verify_digest_header(&bad_256_len54_prefix, body),
        Err(HttpDigestError::MalformedDigest)
    );
    let bad_512_len98_no_colon: String = format!("sha-512=:{}!", "A".repeat(88));
    assert_eq!(
        HttpDigestEngine::verify_digest_header(&bad_512_len98_no_colon, body),
        Err(HttpDigestError::MalformedDigest)
    );
    let bad_512_len98_prefix: String = format!("xxx-512=:{}:", "A".repeat(88));
    assert_eq!(
        HttpDigestEngine::verify_digest_header(&bad_512_len98_prefix, body),
        Err(HttpDigestError::MalformedDigest)
    );
    let multi_mismatch: String = format!("{sha256_hdr}, sha-512=:{}==:", "A".repeat(86));
    assert_eq!(
        HttpDigestEngine::verify_digest_header(&multi_mismatch, body),
        Err(HttpDigestError::MalformedDigest)
    );
    let want_bad_single: WantDigestPreferences = parse_want_digest_header("sha-256=x, sha-512=10");
    assert_eq!(want_bad_single.sha256, None);
    assert_eq!(want_bad_single.sha512, Some(10));
    let ow_engine: HttpDigestEngine =
        HttpDigestEngine::new(HttpDigestConfig::default().with_overwrite_existing(true)).unwrap();
    let mut empty_dq_ctx: Context = make_ctx(Method::Post, "/api/v1", body, &[]);
    let _: Option<VecDeque<String>> = empty_dq_ctx
        .get_mut_response()
        .get_mut_headers()
        .insert(HEADER_CONTENT_DIGEST.to_owned(), VecDeque::new());
    empty_dq_ctx.get_mut_response().set_body(body);
    assert!(ow_engine.sign_response(&mut empty_dq_ctx) > 0);

    assert!(!is_valid_base64_bytes(b"!!!!!!!!!!!!!!!!!!!!"));
    assert!(matches_segment_prefix("/anything", "/"));
    assert!(!matches_segment_prefix("/other", "/api"));

    let big_body: Vec<u8> = vec![b'z'; 5000];
    let bad_b64_256: String = format!("sha-256=:{}!:", "A".repeat(43));
    assert_eq!(
        HttpDigestEngine::verify_digest_header(&bad_b64_256, &big_body),
        Err(HttpDigestError::MalformedDigest)
    );
    let bad_b64_512: String = format!("sha-512=:{}!:", "A".repeat(87));
    assert_eq!(
        HttpDigestEngine::verify_digest_header(&bad_b64_512, &big_body),
        Err(HttpDigestError::MalformedDigest)
    );
    let ok_b64_256: String =
        HttpDigestEngine::compute_header_value(&big_body, DigestAlgorithm::Sha256);
    assert_eq!(
        HttpDigestEngine::verify_digest_header(&ok_b64_256, &big_body),
        Ok(DigestAlgorithm::Sha256)
    );
    let ok_b64_512: String =
        HttpDigestEngine::compute_header_value(&big_body, DigestAlgorithm::Sha512);
    assert_eq!(
        HttpDigestEngine::verify_digest_header(&ok_b64_512, &big_body),
        Ok(DigestAlgorithm::Sha512)
    );

    let mut rep_ctx: Context = Context::default();
    rep_ctx.set_attribute("unrelated", 1u8);
    set_report_attr_reusing_slot(&mut rep_ctx, cached_report_skipped());
    set_report_attr_reusing_slot(&mut rep_ctx, cached_report_skipped());
    set_report_attr_reusing_slot(
        &mut rep_ctx,
        cached_report_verified(DigestAlgorithm::Sha256, DigestFieldKind::ContentDigest),
    );
    let mut big_rep_ctx: Context = Context::default();
    for i in 0..20usize {
        big_rep_ctx.set_attribute(format!("ak_{i}"), i);
    }
    set_report_attr_reusing_slot(&mut big_rep_ctx, cached_report_skipped());
    set_report_attr_reusing_slot(&mut big_rep_ctx, cached_report_skipped());

    let root_ex_eng: HttpDigestEngine = HttpDigestEngine::new(
        HttpDigestConfig::default()
            .with_exclude_path("/")
            .with_exclude_path("/healthz")
            .with_exclude_prefix("/api"),
    )
    .unwrap();
    assert!(root_ex_eng.is_path_excluded("/"));
    assert!(!root_ex_eng.is_path_excluded(""));
    assert!(!root_ex_eng.is_path_excluded("/headers"));
    assert!(!root_ex_eng.is_path_excluded("/otherxx"));
    assert!(!root_ex_eng.is_path_excluded("/app"));
    let pref_root_eng: HttpDigestEngine =
        HttpDigestEngine::new(HttpDigestConfig::default().with_exclude_prefix("/")).unwrap();
    assert!(pref_root_eng.is_path_excluded("/"));
    let non_root_ex_eng: HttpDigestEngine =
        HttpDigestEngine::new(HttpDigestConfig::default().with_exclude_path("/healthz")).unwrap();
    assert!(!non_root_ex_eng.is_path_excluded("/"));
    assert!(!non_root_ex_eng.is_path_excluded("x"));

    let eng_small_other: HttpDigestEngine = HttpDigestEngine::new(
        HttpDigestConfig::default()
            .with_request_policy(RequestDigestPolicy::VerifyIfPresent)
            .with_verify_header(DigestFieldKind::ContentDigest),
    )
    .unwrap();
    let mut small_other_ctx: Context =
        make_ctx(Method::Post, "/api/v1", body, &[("host", "example.com")]);
    assert!(eng_small_other.verify_request(&mut small_other_ctx));

    let mut diff_want_ctx: Context = make_ctx(
        Method::Post,
        "/api/v1",
        body,
        &[
            (HEADER_WANT_CONTENT_DIGEST, "sha-256=10"),
            (HEADER_WANT_REPR_DIGEST, "sha-512=10"),
        ],
    );
    diff_want_ctx.get_mut_response().set_body(body);
    let eng_both_neg: HttpDigestEngine = HttpDigestEngine::new(
        HttpDigestConfig::default()
            .with_sign_header(DigestFieldKind::Both)
            .with_response_signing(ResponseSigningPolicy::NegotiateOnly),
    )
    .unwrap();
    assert_eq!(eng_both_neg.sign_response(&mut diff_want_ctx), 2);

    let mut big_req_hdrs_ctx: Context = make_ctx(Method::Post, "/api/v1", body, &[]);
    for i in 0..20usize {
        big_req_hdrs_ctx
            .get_mut_request()
            .get_mut_headers()
            .insert(format!("x-bh-{i}"), VecDeque::from(["1".to_owned()]));
    }
    big_req_hdrs_ctx.get_mut_request().get_mut_headers().insert(
        HEADER_CONTENT_DIGEST.to_owned(),
        VecDeque::from([sha256_hdr.clone()]),
    );
    big_req_hdrs_ctx.get_mut_request().get_mut_headers().insert(
        HEADER_WANT_CONTENT_DIGEST.to_owned(),
        VecDeque::from(["sha-256=8".to_owned()]),
    );
    for i in 0..20usize {
        big_req_hdrs_ctx
            .get_mut_response()
            .set_header(format!("x-rh-{i}"), "1");
    }
    big_req_hdrs_ctx.get_mut_response().set_body(body);
    let eng_cd: HttpDigestEngine = HttpDigestEngine::new(
        HttpDigestConfig::default()
            .with_request_policy(RequestDigestPolicy::VerifyIfPresent)
            .with_verify_header(DigestFieldKind::ContentDigest)
            .with_response_signing(ResponseSigningPolicy::Sha256)
            .with_overwrite_existing(false),
    )
    .unwrap();
    assert!(eng_cd.verify_request(&mut big_req_hdrs_ctx));
    assert!(eng_cd.sign_response(&mut big_req_hdrs_ctx) > 0);
    assert_eq!(eng_cd.sign_response(&mut big_req_hdrs_ctx), 0);
    let mut big_ci_resp: Context = make_ctx(Method::Post, "/api/v1", body, &[]);
    for i in 0..20usize {
        big_ci_resp
            .get_mut_response()
            .set_header(format!("x-rh-{i}"), "1");
    }
    big_ci_resp
        .get_mut_response()
        .set_header("Content-Digest", &sha256_hdr);
    big_ci_resp.get_mut_response().set_body(body);
    assert_eq!(eng_cd.sign_response(&mut big_ci_resp), 0);

    let eng_rd: HttpDigestEngine = HttpDigestEngine::new(
        HttpDigestConfig::default()
            .with_request_policy(RequestDigestPolicy::VerifyIfPresent)
            .with_verify_header(DigestFieldKind::ReprDigest)
            .with_sign_header(DigestFieldKind::Both)
            .with_response_signing(ResponseSigningPolicy::Sha512),
    )
    .unwrap();
    let mut big_rd_ctx: Context = make_ctx(Method::Post, "/api/v1", body, &[]);
    for i in 0..20usize {
        big_rd_ctx
            .get_mut_request()
            .get_mut_headers()
            .insert(format!("x-bh-{i}"), VecDeque::from(["1".to_owned()]));
    }
    big_rd_ctx.get_mut_request().get_mut_headers().insert(
        HEADER_REPR_DIGEST.to_owned(),
        VecDeque::from([sha256_hdr.clone()]),
    );
    big_rd_ctx.get_mut_response().set_body(body);
    assert!(eng_rd.verify_request(&mut big_rd_ctx));
    assert_eq!(eng_rd.sign_response(&mut big_rd_ctx), 2);

    let eng_both: HttpDigestEngine = HttpDigestEngine::new(
        HttpDigestConfig::default()
            .with_request_policy(RequestDigestPolicy::VerifyIfPresent)
            .with_verify_header(DigestFieldKind::Both)
            .with_sign_header(DigestFieldKind::Both)
            .with_response_signing(ResponseSigningPolicy::Sha256),
    )
    .unwrap();
    assert!(eng_both.verify_request(&mut big_req_hdrs_ctx));
    assert!(eng_both.verify_request(&mut big_rd_ctx));
    let mut small_both_ctx: Context = make_ctx(Method::Post, "/api/v1", body, &[]);
    small_both_ctx.get_mut_response().set_body(body);
    assert_eq!(eng_both.sign_response(&mut small_both_ctx), 2);
}

#[test]
fn test_http_digest_head_frozen_wire_rejections() {
    let rt: Runtime = build_rt();
    rt.block_on(async {
        let (mut stream, mut client_tcp): (Stream, TcpStream) = make_stream_pair().await;
        let eng_401: HttpDigestEngine = HttpDigestEngine::new(
            HttpDigestConfig::default().with_failure_action(DigestFailureAction::Reject401),
        )
        .unwrap();
        let eng_400: HttpDigestEngine = HttpDigestEngine::new(
            HttpDigestConfig::default().with_failure_action(DigestFailureAction::Reject400),
        )
        .unwrap();
        let mut ctx_401: Context = make_ctx(Method::Head, "/api/v1", b"", &[]);
        assert!(
            eng_401
                .send_rejection(&mut stream, &mut ctx_401)
                .await
                .is_ok()
        );
        let mut ctx_400: Context = make_ctx(Method::Head, "/api/v1", b"", &[]);
        assert!(
            eng_400
                .send_rejection(&mut stream, &mut ctx_400)
                .await
                .is_ok()
        );
        let mut buf: [u8; 512] = [0u8; 512];
        let n: usize = client_tcp.read(&mut buf).await.unwrap();
        let wire: &str = from_utf8(&buf[..n]).unwrap();
        assert!(wire.contains("401 Unauthorized"));
    });
}
