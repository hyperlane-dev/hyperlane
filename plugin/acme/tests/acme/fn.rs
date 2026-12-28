use super::*;

#[derive(Debug)]
struct CaptureTransport {
    written: Vec<u8>,
}

impl CaptureTransport {
    fn new() -> Self {
        Self {
            written: Vec::new(),
        }
    }
}

impl AsyncRead for CaptureTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut task::Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for CaptureTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this: &mut Self = self.get_mut();
        this.written.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Transport for CaptureTransport {
    fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok("127.0.0.1:41000".parse::<SocketAddr>().unwrap())
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok("127.0.0.1:80".parse::<SocketAddr>().unwrap())
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn Any> {
        Some(self)
    }
}

fn make_stream() -> Stream {
    Stream::from_transport(CaptureTransport::new(), RequestConfig::default(), false)
}

fn take_written(stream: &mut Stream) -> String {
    let bytes: Vec<u8> = stream
        .get_mut_stream()
        .as_any_mut()
        .and_then(|any: &mut dyn Any| any.downcast_mut::<CaptureTransport>())
        .map(|tr: &mut CaptureTransport| tr.written.clone())
        .unwrap_or_default();
    String::from_utf8_lossy(&bytes).to_string()
}

fn valid_token_43() -> String {
    "EvaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA".to_owned()
}

fn valid_thumbprint_43() -> String {
    "6f1_9A2b3C4d5E6f7G8h9I0j1K2l3M4n5O6p7Q8r9S0".to_owned()
}

fn make_ctx(method: Method, path: &str, host: &str, version: HttpVersion) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_method(method)
        .set_path(path.to_owned())
        .set_host(host.to_owned())
        .set_version(version);
    ctx
}

#[test]
fn config_defaults_builders_and_validation_errors() {
    let def: AcmeConfig = AcmeConfig::default();
    assert_eq!(def.get_mode(), AcmeMode::Enforce);
    assert_eq!(def.get_prefix().as_str(), DEFAULT_ACME_CHALLENGE_PREFIX);
    assert_eq!(def.get_content_type(), AcmeContentType::OctetStream);
    assert!(def.get_reject_unknown_tokens());
    assert!(def.get_reject_non_get_head());
    assert_eq!(def.get_max_challenges(), DEFAULT_MAX_CHALLENGES);

    let token: String = valid_token_43();
    let key_auth: String = format!("{token}.{}", valid_thumbprint_43());

    let built: AcmeConfig = AcmeConfig::default()
        .with_mode(AcmeMode::Monitor)
        .with_prefix("/custom/acme-challenge".to_owned())
        .with_content_type(AcmeContentType::TextPlain)
        .with_allowed_host("Example.COM:80".to_owned())
        .with_account_thumbprint(valid_thumbprint_43())
        .with_reject_unknown_tokens(false)
        .with_reject_non_get_head(false)
        .with_max_challenges(128)
        .with_static_challenge(token.clone(), key_auth.clone());
    assert_eq!(built.get_mode(), AcmeMode::Monitor);
    assert_eq!(built.get_content_type(), AcmeContentType::TextPlain);
    assert_eq!(built.get_max_challenges(), 128);
    let engine: AcmeEngine = AcmeEngine::compile(built).unwrap();
    assert_eq!(engine.mode(), AcmeMode::Monitor);
    assert_eq!(engine.prefix(), "/custom/acme-challenge/");
    assert_eq!(engine.content_type(), AcmeContentType::TextPlain);
    assert!(!engine.store().is_empty());
    assert_eq!(engine.store().len(), 1);
    let dbg_str: String = format!("{engine:?}");
    assert!(dbg_str.contains("AcmeEngine"));

    assert_eq!(
        AcmeEngine::compile(AcmeConfig::default().with_prefix("no-slash".to_owned())).unwrap_err(),
        AcmeError::InvalidPrefix
    );
    assert_eq!(
        AcmeEngine::compile(AcmeConfig::default().with_prefix("/bad\r\n/".to_owned())).unwrap_err(),
        AcmeError::InvalidPrefix
    );
    assert_eq!(
        AcmeEngine::compile(AcmeConfig::default().with_prefix("/".to_owned())).unwrap_err(),
        AcmeError::InvalidPrefix
    );
    assert_eq!(
        AcmeEngine::compile(AcmeConfig::default().with_max_challenges(0)).unwrap_err(),
        AcmeError::InvalidCapacity
    );
    assert_eq!(
        AcmeEngine::compile(AcmeConfig::default().with_allowed_host("bad/host".to_owned()))
            .unwrap_err(),
        AcmeError::InvalidHost
    );
    assert_eq!(
        AcmeEngine::compile(AcmeConfig::default().with_allowed_host("".to_owned())).unwrap_err(),
        AcmeError::InvalidHost
    );
    assert_eq!(
        AcmeEngine::compile(AcmeConfig::default().with_account_thumbprint("short".to_owned()))
            .unwrap_err(),
        AcmeError::InvalidThumbprint
    );
    assert_eq!(
        AcmeEngine::compile(
            AcmeConfig::default().with_static_challenge("bad".to_owned(), key_auth.clone())
        )
        .unwrap_err(),
        AcmeError::InvalidToken
    );
    assert_eq!(
        AcmeEngine::compile(
            AcmeConfig::default().with_static_challenge(token.clone(), "bad\r\nval".to_owned())
        )
        .unwrap_err(),
        AcmeError::InvalidKeyAuthorization
    );

    let all_errs: [AcmeError; 7] = [
        AcmeError::InvalidPrefix,
        AcmeError::InvalidToken,
        AcmeError::InvalidKeyAuthorization,
        AcmeError::InvalidThumbprint,
        AcmeError::InvalidHost,
        AcmeError::InvalidCapacity,
        AcmeError::AlreadyInitialized,
    ];
    for err in all_errs {
        let msg: String = err.to_string();
        assert!(!msg.is_empty());
    }
}

#[test]
fn simd_base64url_token_validation_and_security_boundaries() {
    let t43: String = valid_token_43();
    assert!(is_valid_acme_token(&t43));
    let t64: String = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".to_owned();
    assert!(is_valid_acme_token(&t64));
    let t128: String = format!("{t64}{t64}");
    assert!(is_valid_acme_token(&t128));

    let too_short: String = "a".repeat(42);
    assert!(!is_valid_acme_token(&too_short));
    let too_long: String = "a".repeat(129);
    assert!(!is_valid_acme_token(&too_long));

    let traversal: String = format!("..{}", "a".repeat(43));
    assert!(!is_valid_acme_token(&traversal));
    let slash_mid: String = format!("{}/{}", "a".repeat(22), "b".repeat(22));
    assert!(!is_valid_acme_token(&slash_mid));
    let crlf_tail: String = format!("{}\r\n", "a".repeat(43));
    assert!(!is_valid_acme_token(&crlf_tail));
    let plus_char: String = format!("{}+{}", "a".repeat(20), "b".repeat(23));
    assert!(!is_valid_acme_token(&plus_char));
    let space_in_simd: String = format!("{} {}", "a".repeat(10), "b".repeat(33));
    assert!(!is_valid_acme_token(&space_in_simd));
    let bad_after_32: String = format!("{}!{}", "a".repeat(33), "b".repeat(10));
    assert!(!is_valid_acme_token(&bad_after_32));
    let del_char: String = format!("{}\x7f{}", "a".repeat(20), "b".repeat(23));
    assert!(!is_valid_acme_token(&del_char));
    let non_ascii: String = format!("{}\u{00e9}{}", "a".repeat(20), "b".repeat(23));
    assert!(!is_valid_acme_token(&non_ascii));
}

#[test]
fn dynamic_store_ttl_capacity_thumbprint_and_purge() {
    let cfg: AcmeConfig = AcmeConfig::default().with_max_challenges(2);
    let engine: AcmeEngine = AcmeEngine::compile(cfg).unwrap();
    let t1: String = valid_token_43();
    let t2: String = format!("B{}", &t1[1..]);
    let t3: String = format!("C{}", &t1[1..]);
    let ka1: String = format!("{t1}.{}", valid_thumbprint_43());
    let ka2: String = format!("{t2}.{}", valid_thumbprint_43());
    let ka3: String = format!("{t3}.{}", valid_thumbprint_43());

    engine
        .register_challenge(&t1, &ka1, Some(Duration::from_secs(60)))
        .unwrap();
    assert_eq!(engine.store().len(), 1);
    engine
        .register_challenge(&t1, &ka1, Some(Duration::from_secs(120)))
        .unwrap();
    assert_eq!(engine.store().len(), 1);
    engine
        .register_challenge(&t2, &ka2, Some(Duration::ZERO))
        .unwrap();
    assert_eq!(engine.store().len(), 2);
    thread::sleep(Duration::from_millis(2));
    assert_eq!(engine.purge_expired(), 1);
    assert_eq!(engine.store().len(), 1);

    engine.register_challenge(&t2, &ka2, None).unwrap();
    assert_eq!(
        engine.register_challenge(&t3, &ka3, None).unwrap_err(),
        AcmeError::InvalidCapacity
    );
    assert!(engine.remove_challenge(&t1));
    assert!(!engine.remove_challenge(&t1));
    engine.register_challenge(&t3, &ka3, None).unwrap();

    assert_eq!(
        engine.register_challenge("short", &ka1, None).unwrap_err(),
        AcmeError::InvalidToken
    );
    assert_eq!(
        engine.register_challenge(&t1, "", None).unwrap_err(),
        AcmeError::InvalidKeyAuthorization
    );
    assert_eq!(
        engine.register_thumbprint("bad").unwrap_err(),
        AcmeError::InvalidThumbprint
    );
    engine.register_thumbprint(&valid_thumbprint_43()).unwrap();
    engine.clear_thumbprint();
}

#[tokio::test]
async fn end_to_end_http1_http2_http3_head_errors_hosts_and_monitor() {
    let token: String = valid_token_43();
    let thumb: String = valid_thumbprint_43();
    let key_auth: String = format!("{token}.{thumb}");
    let expired_token: String = format!("Z{}", &token[1..]);
    let unknown_token: String = format!("Y{}", &token[1..]);

    let cfg: AcmeConfig = AcmeConfig::default()
        .with_allowed_host("example.com".to_owned())
        .with_allowed_host("[::1]:80".to_owned())
        .with_static_challenge(token.clone(), key_auth.clone());
    let engine: AcmeEngine = AcmeEngine::compile(cfg).unwrap();
    engine
        .register_challenge(
            &expired_token,
            &format!("{expired_token}.{thumb}"),
            Some(Duration::ZERO),
        )
        .unwrap();
    thread::sleep(Duration::from_millis(2));

    let mut normal_ctx: Context = make_ctx(
        Method::Get,
        "/api/health",
        "example.com",
        HttpVersion::Http1_1,
    );
    assert_eq!(engine.evaluate(&mut normal_ctx), AcmeDecision::Passthrough);

    let challenge_path: String = format!("{DEFAULT_ACME_CHALLENGE_PREFIX}{token}");
    let mut get_ctx: Context = make_ctx(
        Method::Get,
        &challenge_path,
        "EXAMPLE.COM:80",
        HttpVersion::Http1_1,
    );
    assert_eq!(engine.evaluate(&mut get_ctx), AcmeDecision::Served);
    let mut s_get: Stream = make_stream();
    engine.write_staged_response(&mut s_get, &mut get_ctx).await;
    let wire_get: String = take_written(&mut s_get);
    assert!(wire_get.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(wire_get.contains("content-type: application/octet-stream\r\n"));
    assert!(wire_get.contains("cache-control: no-store\r\n"));
    assert!(wire_get.ends_with(&format!("\r\n\r\n{key_auth}")));

    let mut head_ctx: Context = make_ctx(
        Method::Head,
        &challenge_path,
        "[::1]:80",
        HttpVersion::Http1_1,
    );
    assert_eq!(engine.evaluate(&mut head_ctx), AcmeDecision::Served);
    let mut s_head: Stream = make_stream();
    engine
        .write_staged_response(&mut s_head, &mut head_ctx)
        .await;
    let wire_head: String = take_written(&mut s_head);
    assert!(wire_head.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(wire_head.ends_with("\r\n\r\n"));
    assert!(!wire_head.contains(&key_auth));

    let mut h2_ctx: Context = make_ctx(
        Method::Get,
        &challenge_path,
        "example.com",
        HttpVersion::Http2,
    );
    assert_eq!(engine.evaluate(&mut h2_ctx), AcmeDecision::Served);
    let mut s_h2: Stream = make_stream();
    engine.write_staged_response(&mut s_h2, &mut h2_ctx).await;
    let wire_h2: String = take_written(&mut s_h2);
    assert!(wire_h2.contains(&key_auth));

    let mut h3_head_ctx: Context = make_ctx(
        Method::Head,
        &challenge_path,
        "example.com",
        HttpVersion::Http3,
    );
    assert_eq!(engine.evaluate(&mut h3_head_ctx), AcmeDecision::Served);
    let mut s_h3: Stream = make_stream();
    engine
        .write_staged_response(&mut s_h3, &mut h3_head_ctx)
        .await;
    let wire_h3: String = take_written(&mut s_h3);
    assert!(!wire_h3.contains(&key_auth));

    let mut bad_method_ctx: Context = make_ctx(
        Method::Post,
        &challenge_path,
        "example.com",
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate(&mut bad_method_ctx),
        AcmeDecision::MethodNotAllowed
    );
    let mut s_405: Stream = make_stream();
    engine
        .write_staged_response(&mut s_405, &mut bad_method_ctx)
        .await;
    let wire_405: String = take_written(&mut s_405);
    assert!(wire_405.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
    assert!(wire_405.contains("allow: GET, HEAD\r\n"));

    let mut bad_host_ctx: Context = make_ctx(
        Method::Get,
        &challenge_path,
        "evil.example.org",
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate(&mut bad_host_ctx),
        AcmeDecision::HostRejected
    );
    let mut s_403: Stream = make_stream();
    engine
        .write_staged_response(&mut s_403, &mut bad_host_ctx)
        .await;
    let wire_403: String = take_written(&mut s_403);
    assert!(wire_403.starts_with("HTTP/1.1 403 Forbidden\r\n"));

    let mut bad_tok_ctx: Context = make_ctx(
        Method::Get,
        "/.well-known/acme-challenge/../../etc/passwd",
        "example.com",
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate(&mut bad_tok_ctx),
        AcmeDecision::InvalidToken
    );
    let mut s_400: Stream = make_stream();
    engine
        .write_staged_response(&mut s_400, &mut bad_tok_ctx)
        .await;
    let wire_400: String = take_written(&mut s_400);
    assert!(wire_400.starts_with("HTTP/1.1 400 Bad Request\r\n"));

    let exp_path: String = format!("{DEFAULT_ACME_CHALLENGE_PREFIX}{expired_token}");
    let mut exp_ctx: Context =
        make_ctx(Method::Get, &exp_path, "example.com", HttpVersion::Http1_1);
    assert_eq!(engine.evaluate(&mut exp_ctx), AcmeDecision::Expired);
    let mut s_exp: Stream = make_stream();
    engine.write_staged_response(&mut s_exp, &mut exp_ctx).await;
    let wire_exp: String = take_written(&mut s_exp);
    assert!(wire_exp.starts_with("HTTP/1.1 404 Not Found\r\n"));

    let unk_path: String = format!("{DEFAULT_ACME_CHALLENGE_PREFIX}{unknown_token}");
    let mut unk_ctx: Context =
        make_ctx(Method::Get, &unk_path, "example.com", HttpVersion::Http1_1);
    assert_eq!(engine.evaluate(&mut unk_ctx), AcmeDecision::NotFound);
    let mut s_404: Stream = make_stream();
    engine.write_staged_response(&mut s_404, &mut unk_ctx).await;
    let wire_404: String = take_written(&mut s_404);
    assert!(wire_404.starts_with("HTTP/1.1 404 Not Found\r\n"));

    let snap: AcmeMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_total_requests(), 10);
    assert_eq!(snap.get_challenge_requests(), 9);
    assert_eq!(snap.get_challenges_served(), 4);
    assert_eq!(snap.get_unknown_tokens(), 1);
    assert_eq!(snap.get_expired_tokens(), 1);
    assert_eq!(snap.get_invalid_tokens(), 1);
    assert_eq!(snap.get_method_rejected(), 1);
    assert_eq!(snap.get_host_rejected(), 1);
}

#[tokio::test]
async fn thumbprint_mode_passthrough_monitor_and_plugin_hook() {
    let token: String = valid_token_43();
    let thumb: String = valid_thumbprint_43();
    let expected_ka: String = format!("{token}.{thumb}");
    let path: String = format!("{DEFAULT_ACME_CHALLENGE_PREFIX}{token}");

    let tp_engine: AcmeEngine = AcmeEngine::compile(
        AcmeConfig::default()
            .with_content_type(AcmeContentType::TextPlain)
            .with_account_thumbprint(thumb.clone()),
    )
    .unwrap();
    let mut tp_ctx: Context = make_ctx(Method::Get, &path, "any.host", HttpVersion::Http1_1);
    assert_eq!(tp_engine.evaluate(&mut tp_ctx), AcmeDecision::Served);
    let mut s_tp: Stream = make_stream();
    tp_engine
        .write_staged_response(&mut s_tp, &mut tp_ctx)
        .await;
    let wire_tp: String = take_written(&mut s_tp);
    assert!(wire_tp.contains("content-type: text/plain; charset=utf-8\r\n"));
    assert!(wire_tp.ends_with(&format!("\r\n\r\n{expected_ka}")));

    let mon_engine: AcmeEngine = AcmeEngine::compile(
        AcmeConfig::default()
            .with_mode(AcmeMode::Monitor)
            .with_account_thumbprint(thumb.clone()),
    )
    .unwrap();
    let mut mon_ctx: Context = make_ctx(Method::Get, &path, "any.host", HttpVersion::Http1_1);
    assert_eq!(mon_engine.evaluate(&mut mon_ctx), AcmeDecision::Monitored);

    let pass_engine: AcmeEngine = AcmeEngine::compile(
        AcmeConfig::default()
            .with_reject_unknown_tokens(false)
            .with_reject_non_get_head(false),
    )
    .unwrap();
    let mut pass_unk: Context = make_ctx(Method::Get, &path, "any.host", HttpVersion::Http1_1);
    assert_eq!(
        pass_engine.evaluate(&mut pass_unk),
        AcmeDecision::Passthrough
    );
    let mut pass_post: Context = make_ctx(Method::Post, &path, "any.host", HttpVersion::Http1_1);
    assert_eq!(
        pass_engine.evaluate(&mut pass_post),
        AcmeDecision::Passthrough
    );

    assert!(!AcmePlugin::is_initialized());
    assert!(AcmePlugin::engine().is_none());
    assert_eq!(AcmePlugin::metrics().get_total_requests(), 0);
    assert!(AcmePlugin::register_challenge(&token, &expected_ka, None).is_ok());
    assert!(AcmePlugin::register_thumbprint(&thumb).is_ok());
    assert!(!AcmePlugin::remove_challenge(&token));
    assert_eq!(AcmePlugin::purge_expired(), 0);
    let mut s_uninit: Stream = make_stream();
    let mut c_uninit: Context = make_ctx(Method::Get, &path, "any.host", HttpVersion::Http1_1);
    assert_eq!(
        AcmeRequestHook::try_handle_sync(&mut s_uninit, &mut c_uninit),
        Some(Status::Continue)
    );
    let hook_uninit: AcmeRequestHook = AcmeRequestHook::new(&mut s_uninit, &mut c_uninit).await;
    assert_eq!(
        hook_uninit.handle(&mut s_uninit, &mut c_uninit).await,
        Status::Continue
    );

    AcmePlugin::init(AcmeConfig::default().with_account_thumbprint(thumb.clone())).unwrap();
    assert!(AcmePlugin::is_initialized());
    assert!(AcmePlugin::engine().is_some());
    assert_eq!(
        AcmePlugin::init(AcmeConfig::default()).unwrap_err(),
        AcmeError::AlreadyInitialized
    );

    let mut s_fast: Stream = make_stream();
    let mut c_fast: Context = make_ctx(Method::Get, "/normal", "any.host", HttpVersion::Http1_1);
    assert_eq!(
        AcmeRequestHook::try_handle_sync(&mut s_fast, &mut c_fast),
        Some(Status::Continue)
    );
    let hook_nostage: AcmeRequestHook = AcmeRequestHook::new(&mut s_fast, &mut c_fast).await;
    assert_eq!(
        hook_nostage.handle(&mut s_fast, &mut c_fast).await,
        Status::Continue
    );

    let mut s_acme: Stream = make_stream();
    let mut c_acme: Context = make_ctx(Method::Get, &path, "any.host", HttpVersion::Http1_1);
    assert_eq!(
        AcmeRequestHook::try_handle_sync(&mut s_acme, &mut c_acme),
        None
    );
    let hook_acme: AcmeRequestHook = AcmeRequestHook::new(&mut s_acme, &mut c_acme).await;
    assert_eq!(
        hook_acme.handle(&mut s_acme, &mut c_acme).await,
        Status::Reject
    );
    let wire_acme: String = take_written(&mut s_acme);
    assert!(wire_acme.ends_with(&format!("\r\n\r\n{expected_ka}")));
    assert!(AcmePlugin::metrics().get_challenges_served() >= 1);

    let dyn_tok: String = format!("D{}", &token[1..]);
    let dyn_ka: String = format!("{dyn_tok}.{thumb}");
    AcmePlugin::register_challenge(&dyn_tok, &dyn_ka, Some(Duration::from_secs(60))).unwrap();
    assert!(AcmePlugin::remove_challenge(&dyn_tok));
    let _purged: usize = AcmePlugin::purge_expired();
    AcmePlugin::register_thumbprint(&thumb).unwrap();
    let _: Arc<AcmeChallengeStore> = Arc::new(AcmePlugin::engine().unwrap().store().clone());
}

#[tokio::test]
async fn edge_cases_host_set_h2_errors_and_monitor_paths() {
    let token: String = valid_token_43();
    let thumb: String = valid_thumbprint_43();
    let path: String = format!("{DEFAULT_ACME_CHALLENGE_PREFIX}{token}");

    assert!(extract_safe_host("[::1]").is_some());
    assert!(extract_safe_host("[]").is_none());
    assert!(extract_safe_host("[::1]bad").is_none());
    assert!(extract_safe_host("[::1]:0").is_none());
    assert!(extract_safe_host("[::1]:abc").is_none());
    assert!(extract_safe_host("[::1]:99999").is_none());
    assert!(extract_safe_host(":80").is_none());
    assert!(extract_safe_host("a:b:c").is_none());
    assert!(extract_safe_host("example.com:").is_none());
    assert!(extract_safe_host(&"a".repeat(254)).is_none());
    assert!(extract_safe_host("bad\x7fhost").is_none());
    assert!(normalize_acme_prefix("").is_none());
    assert!(normalize_acme_prefix(&format!("/{}", "a".repeat(260))).is_none());
    assert!(!is_valid_key_authorization(&"a".repeat(513)));

    let mut cfg: AcmeConfig = AcmeConfig::default();
    for idx in 0..10usize {
        cfg = cfg.with_allowed_host(format!("h{idx}.example.com"));
    }
    cfg = cfg.with_allowed_host("h0.example.com".to_owned());
    let set_engine: AcmeEngine = AcmeEngine::compile(cfg).unwrap();

    let mut h2_ok_host_ctx: Context =
        make_ctx(Method::Get, &path, "H9.EXAMPLE.COM:443", HttpVersion::Http2);
    assert_eq!(
        set_engine.evaluate(&mut h2_ok_host_ctx),
        AcmeDecision::NotFound
    );
    let mut s_h2_404: Stream = make_stream();
    assert!(
        set_engine
            .write_staged_response(&mut s_h2_404, &mut h2_ok_host_ctx)
            .await
    );
    assert!(take_written(&mut s_h2_404).contains("404"));

    let mut h2_bad_host: Context =
        make_ctx(Method::Get, &path, "other.example.com", HttpVersion::Http2);
    assert_eq!(
        set_engine.evaluate(&mut h2_bad_host),
        AcmeDecision::HostRejected
    );
    let mut s_h2_403: Stream = make_stream();
    assert!(
        set_engine
            .write_staged_response(&mut s_h2_403, &mut h2_bad_host)
            .await
    );
    assert!(take_written(&mut s_h2_403).contains("403"));

    let mut h2_bad_tok: Context = make_ctx(
        Method::Get,
        "/.well-known/acme-challenge/short",
        "h1.example.com",
        HttpVersion::Http2,
    );
    assert_eq!(
        set_engine.evaluate(&mut h2_bad_tok),
        AcmeDecision::InvalidToken
    );
    let mut s_h2_400: Stream = make_stream();
    assert!(
        set_engine
            .write_staged_response(&mut s_h2_400, &mut h2_bad_tok)
            .await
    );
    assert!(take_written(&mut s_h2_400).contains("400"));

    let mut h2_bad_method: Context =
        make_ctx(Method::Delete, &path, "h1.example.com", HttpVersion::Http2);
    assert_eq!(
        set_engine.evaluate(&mut h2_bad_method),
        AcmeDecision::MethodNotAllowed
    );
    let mut s_h2_405: Stream = make_stream();
    assert!(
        set_engine
            .write_staged_response(&mut s_h2_405, &mut h2_bad_method)
            .await
    );
    assert!(take_written(&mut s_h2_405).contains("405"));

    let mut unstaged_ctx: Context = make_ctx(
        Method::Get,
        "/other",
        "h1.example.com",
        HttpVersion::Http1_1,
    );
    let mut s_empty: Stream = make_stream();
    assert!(
        !set_engine
            .write_staged_response(&mut s_empty, &mut unstaged_ctx)
            .await
    );

    let tp_head_engine: AcmeEngine = AcmeEngine::compile(
        AcmeConfig::default()
            .with_content_type(AcmeContentType::OctetStream)
            .with_account_thumbprint(thumb.clone()),
    )
    .unwrap();
    let mut tp_head_ctx: Context =
        make_ctx(Method::Head, &path, "example.com", HttpVersion::Http1_1);
    assert_eq!(
        tp_head_engine.evaluate(&mut tp_head_ctx),
        AcmeDecision::Served
    );
    let mut s_tp_head: Stream = make_stream();
    assert!(
        tp_head_engine
            .write_staged_response(&mut s_tp_head, &mut tp_head_ctx)
            .await
    );
    assert!(take_written(&mut s_tp_head).starts_with("HTTP/1.1 200 OK\r\n"));

    let tp_plain_h2: AcmeEngine = AcmeEngine::compile(
        AcmeConfig::default()
            .with_content_type(AcmeContentType::TextPlain)
            .with_account_thumbprint(thumb.clone()),
    )
    .unwrap();
    let live_tok: String = format!("L{}", &token[1..]);
    tp_plain_h2
        .register_challenge(
            &live_tok,
            &format!("{live_tok}.{thumb}"),
            Some(Duration::from_secs(60)),
        )
        .unwrap();
    let mut live_h2_ctx: Context = make_ctx(
        Method::Get,
        &format!("{DEFAULT_ACME_CHALLENGE_PREFIX}{live_tok}"),
        "example.com",
        HttpVersion::Http2,
    );
    assert_eq!(tp_plain_h2.evaluate(&mut live_h2_ctx), AcmeDecision::Served);
    let mut s_plain_h2: Stream = make_stream();
    assert!(
        tp_plain_h2
            .write_staged_response(&mut s_plain_h2, &mut live_h2_ctx)
            .await
    );
    assert!(take_written(&mut s_plain_h2).contains("text/plain"));

    let mut long_non_acme: Context = make_ctx(
        Method::Get,
        "/some/very/long/application/endpoint/not-acme",
        "example.com",
        HttpVersion::Http1_1,
    );
    assert_eq!(
        tp_plain_h2.evaluate(&mut long_non_acme),
        AcmeDecision::Passthrough
    );

    let mon_engine: AcmeEngine = AcmeEngine::compile(
        AcmeConfig::default()
            .with_mode(AcmeMode::Monitor)
            .with_allowed_host("example.com".to_owned()),
    )
    .unwrap();
    let exp_tok: String = format!("X{}", &token[1..]);
    mon_engine
        .register_challenge(
            &exp_tok,
            &format!("{exp_tok}.{thumb}"),
            Some(Duration::ZERO),
        )
        .unwrap();
    thread::sleep(Duration::from_millis(2));
    let mut m_method: Context = make_ctx(Method::Post, &path, "example.com", HttpVersion::Http1_1);
    assert_eq!(mon_engine.evaluate(&mut m_method), AcmeDecision::Monitored);
    let mut m_host: Context = make_ctx(Method::Get, &path, "evil.com", HttpVersion::Http1_1);
    assert_eq!(mon_engine.evaluate(&mut m_host), AcmeDecision::Monitored);
    let mut m_tok: Context = make_ctx(
        Method::Get,
        "/.well-known/acme-challenge/bad",
        "example.com",
        HttpVersion::Http1_1,
    );
    assert_eq!(mon_engine.evaluate(&mut m_tok), AcmeDecision::Monitored);
    let mut m_exp: Context = make_ctx(
        Method::Get,
        &format!("{DEFAULT_ACME_CHALLENGE_PREFIX}{exp_tok}"),
        "example.com",
        HttpVersion::Http1_1,
    );
    assert_eq!(mon_engine.evaluate(&mut m_exp), AcmeDecision::Monitored);
    let mut m_unk: Context = make_ctx(Method::Get, &path, "example.com", HttpVersion::Http1_1);
    assert_eq!(mon_engine.evaluate(&mut m_unk), AcmeDecision::Monitored);

    let exp_pass_engine: AcmeEngine =
        AcmeEngine::compile(AcmeConfig::default().with_reject_unknown_tokens(false)).unwrap();
    exp_pass_engine
        .register_challenge(
            &exp_tok,
            &format!("{exp_tok}.{thumb}"),
            Some(Duration::ZERO),
        )
        .unwrap();
    thread::sleep(Duration::from_millis(2));
    let mut ep_ctx: Context = make_ctx(
        Method::Get,
        &format!("{DEFAULT_ACME_CHALLENGE_PREFIX}{exp_tok}"),
        "example.com",
        HttpVersion::Http1_1,
    );
    assert_eq!(
        exp_pass_engine.evaluate(&mut ep_ctx),
        AcmeDecision::Passthrough
    );
}

#[test]
fn test_acme_r80_coverage_edges() {
    assert!(is_all_base64url_simd(b"abc-123_XYZ"));
    assert!(!is_all_base64url_simd(b"abc$123"));
    assert!(is_all_base64url_simd(b"0123456789abcdef_XYZ"));
    assert!(!is_all_base64url_simd(b"0123456789abcdef_XY$"));
    assert!(extract_safe_host("[::1/bad]").is_none());
    assert!(extract_safe_host("example.com\r\n").is_none());
    assert!(extract_safe_host("example.com/bad").is_none());
    assert!(extract_safe_host("   ").is_none());
    assert!(extract_safe_host(&"a".repeat(MAX_HOST_LEN + 2)).is_none());
    let mut nbuf: [MaybeUninit<u8>; 20] = [const { MaybeUninit::uninit() }; 20];
    assert_eq!(format_usize_stack(0, &mut nbuf), b"0");
    assert_eq!(format_usize_stack(7, &mut nbuf), b"7");
    assert_eq!(format_usize_stack(42, &mut nbuf), b"42");
    assert_eq!(format_usize_stack(105, &mut nbuf), b"105");
    assert_eq!(format_usize_stack(12_345, &mut nbuf), b"12345");
    let mut ctx_small: Context = make_ctx(Method::Get, "/", "example.com", HttpVersion::Http1_1);
    assert!(take_staged_acme_response(&mut ctx_small).is_none());
    ctx_small.set_attribute("other", 1usize);
    assert!(take_staged_acme_response(&mut ctx_small).is_none());
    store_staged_acme_response(&mut ctx_small, AcmeStagedResponse::NotFound);
    store_staged_acme_response(&mut ctx_small, AcmeStagedResponse::MethodNotAllowed);
    assert!(matches!(
        take_staged_acme_response(&mut ctx_small),
        Some(AcmeStagedResponse::MethodNotAllowed)
    ));
    let shared_slot: ArcAnySendSync = Arc::clone(
        ctx_small
            .get_attributes()
            .get(ACME_STAGED_RESPONSE_MAP_KEY)
            .unwrap(),
    );
    store_staged_acme_response(&mut ctx_small, AcmeStagedResponse::NotFound);
    assert!(take_staged_acme_response(&mut ctx_small).is_some());
    drop(shared_slot);
    let _: Option<ArcAnySendSync> = ctx_small
        .get_mut_attributes()
        .insert(ACME_STAGED_RESPONSE_MAP_KEY.to_owned(), Arc::new(99u8));
    assert!(take_staged_acme_response(&mut ctx_small).is_none());
    store_staged_acme_response(&mut ctx_small, AcmeStagedResponse::NotFound);
    let shared_take: ArcAnySendSync = Arc::clone(
        ctx_small
            .get_attributes()
            .get(ACME_STAGED_RESPONSE_MAP_KEY)
            .unwrap(),
    );
    assert!(take_staged_acme_response(&mut ctx_small).is_none());
    drop(shared_take);
    let mut ctx_big: Context = make_ctx(Method::Get, "/", "example.com", HttpVersion::Http1_1);
    for i in 0..20usize {
        ctx_big.set_attribute(format!("acme-pad-{i}"), i);
    }
    assert!(take_staged_acme_response(&mut ctx_big).is_none());
    store_staged_acme_response(&mut ctx_big, AcmeStagedResponse::NotFound);
    store_staged_acme_response(&mut ctx_big, AcmeStagedResponse::MethodNotAllowed);
    assert!(matches!(
        take_staged_acme_response(&mut ctx_big),
        Some(AcmeStagedResponse::MethodNotAllowed)
    ));
    let eng: AcmeEngine = AcmeEngine::compile(AcmeConfig::default()).unwrap();
    let mut ctx_near_prefix: Context = make_ctx(
        Method::Get,
        "/.well-known/not-acme-challenge/0123456789012345678901234567890123456789012",
        "example.com",
        HttpVersion::Http1_1,
    );
    assert_eq!(
        eng.evaluate(&mut ctx_near_prefix),
        AcmeDecision::Passthrough
    );
    let mut host_buf: [MaybeUninit<u8>; MAX_HOST_LEN] = [MaybeUninit::uninit(); MAX_HOST_LEN];
    assert!(has_ascii_uppercase(b"EXAMPLE-HOST-0123456.COM"));
    assert_eq!(
        ascii_lowercase_host_stack(b"EXAMPLE-HOST-0123456.COM", &mut host_buf),
        "example-host-0123456.com"
    );
    assert!(challenge_shard_index("short-tok") < CHALLENGE_SHARD_COUNT);
}
