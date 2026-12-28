use super::*;

#[derive(Clone, Copy, Default)]
struct WebhookEchoRoute;

impl ServerHook for WebhookEchoRoute {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let info: String = WebhookEvent::from_context(ctx)
            .map(|ev: WebhookEvent| {
                format!(
                    "secret={}|len={}|verified={}",
                    ev.get_secret_id(),
                    ev.get_body_len(),
                    ev.get_verified()
                )
            })
            .unwrap_or_else(|| "unverified".to_owned());
        ctx.get_mut_response()
            .set_status_code(HttpStatus::Ok.code())
            .set_body(info.into_bytes());
        let wire: Vec<u8> = ctx.get_mut_response().build();
        let _: Result<(), ResponseError> = stream.try_send(&wire).await;
        Status::Continue
    }
}

async fn start_server(server: &mut Server) -> Result<(ServerControlHook, u16), String> {
    let listener: TcpListener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e: io::Error| format!("bind failed: {e}"))?;
    let port: u16 = listener
        .local_addr()
        .map_err(|e: io::Error| format!("local_addr failed: {e}"))?
        .port();
    let mut cfg: ServerConfig = ServerConfig::default();
    cfg.set_address(format!("127.0.0.1:{port}"))
        .set_protocol(ServerProtocol::Http1);
    server.server_config(cfg);
    drop(listener);
    let control: ServerControlHook = server
        .run()
        .await
        .map_err(|e: Box<ServerError>| format!("run failed: {e}"))?;
    Ok((control, port))
}

async fn send_raw(port: u16, req: &str) -> Result<String, String> {
    let res: Result<io::Result<Vec<u8>>, Elapsed> = timeout(Duration::from_secs(5), async {
        let mut conn: TcpStream = TcpStream::connect(("127.0.0.1", port)).await?;
        conn.write_all(req.as_bytes()).await?;
        let mut out: Vec<u8> = Vec::new();
        conn.read_to_end(&mut out).await?;
        Ok(out)
    })
    .await;
    let bytes: Vec<u8> = res
        .map_err(|_: Elapsed| "timeout".to_owned())?
        .map_err(|e: io::Error| format!("io error: {e}"))?;
    from_utf8(&bytes)
        .map(|s: &str| s.to_owned())
        .map_err(|e: Utf8Error| format!("utf8 error: {e}"))
}

#[test]
fn test_webhook_fips180_sha256_and_rfc4231_hmac_vectors() {
    assert_eq!(
        WebhookVerifier::encode_hex_32(&WebhookVerifier::sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        WebhookVerifier::encode_hex_32(&WebhookVerifier::sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        WebhookVerifier::encode_hex_32(&WebhookVerifier::sha256(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    let case1_key: [u8; 20] = [0x0bu8; 20];
    let case1_mac: [u8; 32] = WebhookVerifier::hmac_sha256(&case1_key, b"Hi There");
    assert_eq!(
        WebhookVerifier::encode_hex_32(&case1_mac),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    let case2_mac: [u8; 32] =
        WebhookVerifier::hmac_sha256(b"Jefe", b"what do ya want for nothing?");
    assert_eq!(
        WebhookVerifier::encode_hex_32(&case2_mac),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    let case3_key: [u8; 20] = [0xaau8; 20];
    let case3_data: [u8; 50] = [0xddu8; 50];
    let case3_mac: [u8; 32] = WebhookVerifier::hmac_sha256(&case3_key, &case3_data);
    assert_eq!(
        WebhookVerifier::encode_hex_32(&case3_mac),
        "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
    );
    let case4_key: [u8; 25] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
    ];
    let case4_data: [u8; 50] = [0xcdu8; 50];
    let case4_mac: [u8; 32] = WebhookVerifier::hmac_sha256(&case4_key, &case4_data);
    assert_eq!(
        WebhookVerifier::encode_hex_32(&case4_mac),
        "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
    );
    let case6_key: [u8; 131] = [0xaau8; 131];
    let case6_mac: [u8; 32] = WebhookVerifier::hmac_sha256(
        &case6_key,
        b"Test Using Larger Than Block-Size Key - Hash Key First",
    );
    assert_eq!(
        WebhookVerifier::encode_hex_32(&case6_mac),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );
    let case7_mac: [u8; 32] = WebhookVerifier::hmac_sha256(
        &case6_key,
        b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.",
    );
    assert_eq!(
        WebhookVerifier::encode_hex_32(&case7_mac),
        "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
    );
    let split_mac: [u8; 32] =
        HmacSha256Key::new(b"Jefe").sign_parts(&[b"what do ya ", b"want for ", b"nothing?"]);
    assert_eq!(split_mac, case2_mac);
    assert!(WebhookVerifier::constant_time_eq(&case1_mac, &case1_mac));
    assert!(!WebhookVerifier::constant_time_eq(&case1_mac, &case2_mac));
    assert!(!WebhookVerifier::constant_time_eq(
        &case1_mac,
        &case1_mac[..31]
    ));
    let b64: String = WebhookVerifier::encode_base64_32(&case1_mac);
    assert_eq!(WebhookVerifier::decode_base64_32(&b64), Some(case1_mac));
    assert_eq!(
        WebhookVerifier::decode_base64_32(b64.trim_end_matches('=')),
        Some(case1_mac)
    );
    assert_eq!(
        WebhookVerifier::decode_hex_32(&WebhookVerifier::encode_hex_32(&case2_mac)),
        Some(case2_mac)
    );
}

#[test]
fn test_webhook_schemes_rotation_skew_and_replay_defense() {
    let now: u64 = 1_750_000_000;
    let cfg: WebhookConfig = WebhookConfig::default()
        .with_endpoint(
            WebhookEndpoint::stripe(
                "/webhooks/stripe",
                vec![
                    WebhookSecret::new("stripe-old", b"whsec_old_secret".to_vec()),
                    WebhookSecret::new("stripe-new", b"whsec_new_secret".to_vec()),
                ],
            )
            .with_tolerance_secs(300)
            .with_replay_ttl_secs(600),
        )
        .with_endpoint(WebhookEndpoint::github(
            "/webhooks/github",
            vec![WebhookSecret::new("gh-primary", b"gh_secret_123".to_vec())],
        ))
        .with_endpoint(WebhookEndpoint::shopify(
            "/webhooks/shopify",
            vec![WebhookSecret::new(
                "shop-primary",
                b"shop_secret_456".to_vec(),
            )],
        ));
    let verifier: WebhookVerifier = WebhookVerifier::new(cfg);
    let body: &[u8] = b"{\"id\":\"evt_1\",\"type\":\"invoice.paid\"}";
    let ts_str: String = now.to_string();
    let stripe_sig: [u8; 32] =
        HmacSha256Key::new(b"whsec_new_secret").sign_parts(&[ts_str.as_bytes(), b".", body]);
    let stripe_hdr: String = format!(
        "t={ts_str},v1={},v1={}",
        WebhookVerifier::encode_hex_32(&[0x11u8; 32]),
        WebhookVerifier::encode_hex_32(&stripe_sig)
    );
    let mut stripe_ctx: Context = Context::default();
    stripe_ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/webhooks/stripe".to_owned())
        .set_body(body.to_vec());
    stripe_ctx.get_mut_request().get_mut_headers().insert(
        HEADER_STRIPE_SIGNATURE.to_owned(),
        VecDeque::from([stripe_hdr.clone()]),
    );
    let ev: WebhookEvent = verifier
        .verify_context_at(&mut stripe_ctx, now)
        .unwrap()
        .unwrap();
    assert_eq!(ev.get_secret_id(), "stripe-new");
    assert_eq!(ev.try_get_timestamp(), Some(now));
    assert_eq!(WebhookEvent::from_context(&stripe_ctx), Some(ev));
    assert_eq!(
        verifier.verify_context_at(&mut stripe_ctx, now),
        Err(WebhookRejectReason::ReplayDetected)
    );
    let stale_ts: u64 = now - 301;
    let stale_ts_str: String = stale_ts.to_string();
    let stale_sig: [u8; 32] =
        HmacSha256Key::new(b"whsec_old_secret").sign_parts(&[stale_ts_str.as_bytes(), b".", body]);
    let mut stale_ctx: Context = Context::default();
    stale_ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/webhooks/stripe".to_owned())
        .set_body(body.to_vec());
    stale_ctx.get_mut_request().get_mut_headers().insert(
        HEADER_STRIPE_SIGNATURE.to_owned(),
        VecDeque::from([format!(
            "t={stale_ts_str},v1={}",
            WebhookVerifier::encode_hex_32(&stale_sig)
        )]),
    );
    assert_eq!(
        verifier.verify_context_at(&mut stale_ctx, now),
        Err(WebhookRejectReason::TimestampOutOfRange)
    );
    let gh_sig: [u8; 32] = WebhookVerifier::hmac_sha256(b"gh_secret_123", body);
    let mut gh_ctx: Context = Context::default();
    gh_ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/webhooks/github".to_owned())
        .set_body(body.to_vec());
    gh_ctx.get_mut_request().get_mut_headers().insert(
        HEADER_GITHUB_SIGNATURE_256.to_owned(),
        VecDeque::from([format!(
            "sha256={}",
            WebhookVerifier::encode_hex_32(&gh_sig)
        )]),
    );
    gh_ctx.get_mut_request().get_mut_headers().insert(
        HEADER_GITHUB_DELIVERY.to_owned(),
        VecDeque::from(["deliv-001".to_owned()]),
    );
    let gh_ev: WebhookEvent = verifier
        .verify_context_at(&mut gh_ctx, now)
        .unwrap()
        .unwrap();
    assert_eq!(gh_ev.get_secret_id(), "gh-primary");
    assert_eq!(gh_ev.try_get_delivery_id().as_deref(), Some("deliv-001"));
    let shop_sig: [u8; 32] = WebhookVerifier::hmac_sha256(b"shop_secret_456", body);
    let mut shop_ctx: Context = Context::default();
    shop_ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/webhooks/shopify".to_owned())
        .set_body(body.to_vec());
    shop_ctx.get_mut_request().get_mut_headers().insert(
        HEADER_SHOPIFY_HMAC_SHA256.to_owned(),
        VecDeque::from([WebhookVerifier::encode_base64_32(&shop_sig)]),
    );
    let shop_ev: WebhookEvent = verifier
        .verify_context_at(&mut shop_ctx, now)
        .unwrap()
        .unwrap();
    assert_eq!(shop_ev.get_secret_id(), "shop-primary");
}

#[tokio::test]
async fn test_webhook_end_to_end_hyperlane_server() -> Result<(), String> {
    let mut unconfigured: Server = Server::default();
    unconfigured
        .request_middleware::<WebhookHook>()
        .route::<WebhookEchoRoute>("/webhooks/stripe");
    let (ctrl0, port0): (ServerControlHook, u16) = start_server(&mut unconfigured).await?;
    let resp0: String = send_raw(
        port0,
        "POST /webhooks/stripe HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )
    .await?;
    ctrl0.shutdown().await;
    ctrl0.wait().await;
    assert!(resp0.starts_with("HTTP/1.1 200 OK"), "got: {resp0}");
    assert!(resp0.ends_with("unverified"), "got: {resp0}");
    let (mut direct_stream, direct_client): (Stream, TcpStream) = make_direct_stream().await;
    let mut uninit_ctx: Context = Context::default();
    let uninit_hook: WebhookHook = WebhookHook::new(&mut direct_stream, &mut uninit_ctx).await;
    assert_eq!(
        uninit_hook
            .handle(&mut direct_stream, &mut uninit_ctx)
            .await,
        Status::Continue
    );
    let cfg: WebhookConfig = WebhookConfig::default().with_endpoint(WebhookEndpoint::stripe(
        "/webhooks/stripe",
        vec![WebhookSecret::new(
            "live-v2",
            b"whsec_live_rotation".to_vec(),
        )],
    ));
    let _: &WebhookPlugin = WebhookPlugin::init(cfg);
    let mut server: Server = Server::default();
    server
        .request_middleware::<WebhookHook>()
        .route::<WebhookEchoRoute>("/webhooks/stripe");
    let (ctrl, port): (ServerControlHook, u16) = start_server(&mut server).await?;
    let body: &str = "{\"event\":\"charge.succeeded\",\"amount\":4200}";
    let now_str: String = WebhookVerifier::webhook_now_secs().to_string();
    let mac: [u8; 32] = HmacSha256Key::new(b"whsec_live_rotation").sign_parts(&[
        now_str.as_bytes(),
        b".",
        body.as_bytes(),
    ]);
    let valid_req: String = format!(
        "POST /webhooks/stripe HTTP/1.1\r\nHost: 127.0.0.1\r\nStripe-Signature: t={now_str},v1={}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        WebhookVerifier::encode_hex_32(&mac),
        body.len()
    );
    let ok_resp: String = send_raw(port, &valid_req).await?;
    assert!(ok_resp.starts_with("HTTP/1.1 200 OK"), "got ok: {ok_resp}");
    assert!(
        ok_resp.ends_with(&format!("secret=live-v2|len={}|verified=true", body.len())),
        "got ok: {ok_resp}"
    );
    let replay_resp: String = send_raw(port, &valid_req).await?;
    assert!(
        replay_resp.starts_with("HTTP/1.1 409 Conflict"),
        "got replay: {replay_resp}"
    );
    let bad_req: String = format!(
        "POST /webhooks/stripe HTTP/1.1\r\nHost: 127.0.0.1\r\nStripe-Signature: t={now_str},v1={}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        WebhookVerifier::encode_hex_32(&[0xAAu8; 32]),
        body.len()
    );
    let bad_resp: String = send_raw(port, &bad_req).await?;
    assert!(
        bad_resp.starts_with("HTTP/1.1 401 Unauthorized"),
        "got bad: {bad_resp}"
    );
    ctrl.shutdown().await;
    ctrl.wait().await;
    let mut direct_ok_ctx: Context = Context::default();
    direct_ok_ctx
        .get_mut_request()
        .set_path("/unmatched".to_owned());
    let direct_ok_hook: WebhookHook =
        WebhookHook::new(&mut direct_stream, &mut direct_ok_ctx).await;
    assert_eq!(
        direct_ok_hook
            .handle(&mut direct_stream, &mut direct_ok_ctx)
            .await,
        Status::Continue
    );
    let mut direct_err_ctx: Context = Context::default();
    direct_err_ctx
        .get_mut_request()
        .set_path("/webhooks/stripe".to_owned());
    let direct_err_hook: WebhookHook =
        WebhookHook::new(&mut direct_stream, &mut direct_err_ctx).await;
    assert_eq!(
        direct_err_hook
            .handle(&mut direct_stream, &mut direct_err_ctx)
            .await,
        Status::Reject
    );
    drop(direct_stream);
    drop(direct_client);
    Ok(())
}

async fn make_direct_stream() -> (Stream, TcpStream) {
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

#[test]
fn test_webhook_scalar_sha256_streaming_and_helpers() {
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
        WebhookVerifier::sha256(b"abc")
    );
    let mut st: Sha256State = Sha256State::default();
    st.update(&[b'a'; 10]);
    st.update(&[b'a'; 10]);
    st.update(&[b'a'; 108]);
    let d128: [u8; 32] = st.finalize();
    assert_eq!(d128, WebhookVerifier::sha256(&[b'a'; 128]));
    let mut st58: Sha256State = Sha256State::new();
    st58.update(&[b'b'; 58]);
    assert_eq!(st58.finalize(), WebhookVerifier::sha256(&[b'b'; 58]));
    let mut hasher: DigestIdentityHasher = DigestIdentityHasher::default();
    hasher.write(&[1u8; 16]);
    assert_ne!(hasher.finish(), 0u64);
    hasher.write(&[2u8; 10]);
    assert_ne!(hasher.finish(), 0u64);
    hasher.write(&[1u8, 2u8, 3u8]);
    assert_eq!(hasher.finish(), 0x010203u64);
    let key: HmacSha256Key = HmacSha256Key::new(b"secret");
    assert_eq!(
        WebhookVerifier::hmac_sha256(b"cache-k1", b"m"),
        WebhookVerifier::hmac_sha256(b"cache-k1", b"m")
    );
    assert_ne!(
        WebhookVerifier::hmac_sha256(b"cache-k1", b"m"),
        WebhookVerifier::hmac_sha256(b"cache-k2", b"m")
    );
    assert!(format!("{key:?}").contains(DEBUG_REDACTED));
    let sec: WebhookSecret = WebhookSecret::new("k1", b"secret".to_vec());
    assert!(format!("{sec:?}").contains(DEBUG_REDACTED));
    assert_eq!(
        key.sign_parts(&[b"hello ", b"world"]),
        key.sign(b"hello world")
    );
    let long_a: [u8; 40] = [b'a'; 40];
    let long_b: [u8; 30] = [b'b'; 30];
    let mut concat_ab: Vec<u8> = Vec::new();
    concat_ab.extend_from_slice(&long_a);
    concat_ab.extend_from_slice(&long_b);
    concat_ab.push(b'c');
    assert_eq!(
        key.sign_parts(&[&long_a, &long_b, b"c"]),
        key.sign(&concat_ab)
    );
    let mid_c: [u8; 47] = [b'c'; 47];
    let mut concat_mid: Vec<u8> = Vec::new();
    concat_mid.extend_from_slice(b"1234567890.");
    concat_mid.extend_from_slice(&mid_c);
    assert_eq!(
        key.sign_parts(&[b"1234567890", b".", &mid_c]),
        key.sign(&concat_mid)
    );
    assert!(WebhookVerifier::constant_time_eq(
        b"0123456789",
        b"0123456789"
    ));
    assert!(!WebhookVerifier::constant_time_eq(
        b"0123456789",
        b"0123456780"
    ));
    assert_eq!(WebhookVerifier::decode_hex_32("short"), None);
    assert_eq!(WebhookVerifier::decode_hex_32(&"z".repeat(64)), None);
    assert_eq!(WebhookVerifier::decode_base64_32("short"), None);
    assert_eq!(WebhookVerifier::decode_base64_32(&"A".repeat(44)), None);
    assert_eq!(WebhookVerifier::decode_base64_32(&"!".repeat(43)), None);
    assert_eq!(
        WebhookVerifier::decode_base64_32(&format!("{}B", "A".repeat(42))),
        None
    );
    let empty_hdrs: RequestHeaders = RequestHeaders::default();
    assert_eq!(find_header_back_ref(&empty_hdrs, "x"), None);
    assert_eq!(normalize_prefix("/"), "/");
    assert_eq!(normalize_prefix("   "), "/");
    assert_eq!(normalize_prefix("/hooks/"), "/hooks");
    assert!(path_matches_prefix("/any", "/"));
    assert!(!path_matches_prefix("/h", "/hooks"));
    assert!(!path_matches_prefix("/other", "/hooks"));
    assert!(path_matches_prefix("/hooks", "/hooks"));
    assert!(path_matches_prefix("/hooks/a", "/hooks"));
    assert!(!path_matches_prefix("/hooks2", "/hooks"));
    let ev: WebhookEvent = WebhookEvent {
        endpoint_prefix: "/w".to_owned(),
        secret_id: "s1".to_owned(),
        timestamp: Some(1),
        delivery_id: Some("d1".to_owned()),
        body_len: 2,
        verified: true,
    };
    let mut ctx: Context = Context::default();
    assert!(find_webhook_event_ref(&ctx).is_none());
    assert!(take_webhook_reject_reason(&mut ctx).is_none());
    ctx.set_attribute("other", 1u32);
    assert!(find_webhook_event_ref(&ctx).is_none());
    assert!(take_webhook_reject_reason(&mut ctx).is_none());
    store_webhook_event_attr(&mut ctx, ev.clone());
    assert_eq!(find_webhook_event_ref(&ctx), Some(&ev));
    store_webhook_event_attr(&mut ctx, ev.clone());
    let pinned: ArcAnySendSync = Arc::clone(
        ctx.get_attributes()
            .get(ATTR_WEBHOOK_EVENT_MAP_KEY)
            .unwrap(),
    );
    store_webhook_event_attr(&mut ctx, ev.clone());
    drop(pinned);
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_WEBHOOK_EVENT_MAP_KEY.to_owned(), Arc::new(5u32));
    store_webhook_event_attr(&mut ctx, ev.clone());
    let mut cap_ctx: Context = Context::default();
    cap_ctx.get_mut_attributes().reserve(32);
    cap_ctx.set_attribute("k", 1u32);
    assert!(find_webhook_event_ref(&cap_ctx).is_none());
    store_webhook_event_attr(&mut cap_ctx, ev.clone());
    assert_eq!(find_webhook_event_ref(&cap_ctx), Some(&ev));
    let mut big_ctx: Context = Context::default();
    big_ctx.set_attribute("a", 1u32);
    big_ctx.set_attribute("b", 2u32);
    big_ctx.set_attribute("c", 3u32);
    assert!(find_webhook_event_ref(&big_ctx).is_none());
    store_webhook_event_attr(&mut big_ctx, ev.clone());
    assert_eq!(find_webhook_event_ref(&big_ctx), Some(&ev));
    let mut rej_ctx: Context = Context::default();
    store_webhook_reject_reason(&mut rej_ctx, WebhookRejectReason::BodyTooLarge);
    store_webhook_reject_reason(&mut rej_ctx, WebhookRejectReason::ReplayDetected);
    assert_eq!(
        take_webhook_reject_reason(&mut rej_ctx),
        Some(WebhookRejectReason::ReplayDetected)
    );
    rej_ctx.set_attribute("extra", 1u32);
    store_webhook_reject_reason(&mut rej_ctx, WebhookRejectReason::MissingSignature);
    assert_eq!(
        take_webhook_reject_reason(&mut rej_ctx),
        Some(WebhookRejectReason::InvalidSignature)
    );
}

#[test]
fn test_webhook_replay_cache_and_endpoint_edge_cases() {
    let cache: ReplayNonceCache = ReplayNonceCache::new(2);
    assert!(cache.is_empty());
    assert_eq!(cache.len(), 0);
    assert!(cache.check_and_insert([1u8; 32], 100, 0));
    let mut d0_a: [u8; 32] = [0u8; 32];
    d0_a[1] = 1;
    let mut d0_b: [u8; 32] = [0u8; 32];
    d0_b[1] = 2;
    let mut d0_c: [u8; 32] = [0u8; 32];
    d0_c[1] = 3;
    let mut d0_d: [u8; 32] = [0u8; 32];
    d0_d[1] = 4;
    let mut d1_a: [u8; 32] = [1u8; 32];
    d1_a[1] = 1;
    assert!(cache.check_and_insert(d0_a, 100, 10));
    assert!(!cache.check_and_insert(d0_a, 105, 10));
    assert!(cache.check_and_insert(d0_a, 120, 10));
    assert!(cache.check_and_insert(d0_b, 120, 50));
    assert!(cache.check_and_insert(d0_c, 135, 50));
    assert!(cache.check_and_insert(d0_d, 136, 50));
    assert!(cache.check_and_insert(d1_a, 136, 50));
    assert!(!cache.is_empty());
    let poisoned_cache: ReplayNonceCache = ReplayNonceCache::new(4);
    let poisoned_clone: ReplayNonceCache = poisoned_cache.clone();
    let _: Result<(), Box<dyn Any + Send>> = thread::spawn(move || {
        let _g: MutexGuard<'_, ReplayShardMap> = poisoned_clone.inner.shards[0].map.lock().unwrap();
        panic!("intentional poison");
    })
    .join();
    assert!(poisoned_cache.check_and_insert([0u8; 32], 100, 10));
    let body: &[u8] = b"payload";
    let now: u64 = 1_750_000_000;
    let stripe_ep: WebhookEndpoint =
        WebhookEndpoint::stripe("/stripe", vec![WebhookSecret::new("s1", b"k1".to_vec())])
            .with_secret(WebhookSecret::new("s2", b"k1".to_vec()))
            .with_tolerance_secs(0)
            .with_replay_ttl_secs(0)
            .with_max_body_bytes(16);
    let single_verifier: WebhookVerifier = WebhookVerifier::new(
        WebhookConfig::default()
            .with_replay_max_entries(8)
            .with_endpoint(stripe_ep),
    );
    assert!(single_verifier.get_replay_cache().is_empty());
    assert!(
        !single_verifier
            .reject_wire(WebhookRejectReason::BodyTooLarge)
            .is_empty()
    );
    let mut unmatched_ctx: Context = Context::default();
    unmatched_ctx
        .get_mut_request()
        .set_path("/other".to_owned());
    assert_eq!(
        single_verifier.verify_context_at(&mut unmatched_ctx, now),
        Ok(None)
    );
    assert_eq!(single_verifier.verify_context(&mut unmatched_ctx), Ok(None));
    assert_eq!(
        single_verifier.verify_context_hook(&mut unmatched_ctx),
        Ok(())
    );
    let mut big_body_ctx: Context = Context::default();
    big_body_ctx
        .get_mut_request()
        .set_path("/stripe".to_owned())
        .set_body(vec![b'x'; 32]);
    assert_eq!(
        single_verifier.verify_context_at(&mut big_body_ctx, now),
        Err(WebhookRejectReason::BodyTooLarge)
    );
    let mut no_sig_ctx: Context = Context::default();
    no_sig_ctx
        .get_mut_request()
        .set_path("/stripe".to_owned())
        .set_body(body.to_vec());
    assert_eq!(
        single_verifier.verify_context_at(&mut no_sig_ctx, now),
        Err(WebhookRejectReason::MissingSignature)
    );
    let mut no_ts_ctx: Context = no_sig_ctx.clone();
    no_ts_ctx.get_mut_request().get_mut_headers().insert(
        HEADER_STRIPE_SIGNATURE.to_owned(),
        VecDeque::from(["no_equals,v0=abc".to_owned()]),
    );
    assert_eq!(
        single_verifier.verify_context_at(&mut no_ts_ctx, now),
        Err(WebhookRejectReason::MissingTimestamp)
    );
    let mut no_v1_ctx: Context = no_sig_ctx.clone();
    no_v1_ctx.get_mut_request().get_mut_headers().insert(
        HEADER_STRIPE_SIGNATURE.to_owned(),
        VecDeque::from([format!("t={now},t=999,v1=badhex")]),
    );
    assert_eq!(
        single_verifier.verify_context_at(&mut no_v1_ctx, now),
        Err(WebhookRejectReason::MalformedSignature)
    );
    let ts_s: String = now.to_string();
    let good_mac: [u8; 32] = HmacSha256Key::new(b"k1").sign_parts(&[ts_s.as_bytes(), b".", body]);
    let good_hex: String = WebhookVerifier::encode_hex_32(&good_mac);
    let dummy_hex: String = WebhookVerifier::encode_hex_32(&[0x22u8; 32]);
    let mut many_v1: String = format!("t={ts_s}");
    for _ in 0..STRIPE_STACK_CANDIDATES {
        many_v1.push_str(",v1=");
        many_v1.push_str(&dummy_hex);
    }
    many_v1.push_str(",v1=");
    many_v1.push_str(&dummy_hex);
    many_v1.push_str(",v1=");
    many_v1.push_str(&good_hex);
    many_v1.push_str(",v1=");
    many_v1.push_str(&good_hex);
    let mut extra_ctx: Context = no_sig_ctx.clone();
    extra_ctx.get_mut_request().get_mut_headers().insert(
        HEADER_STRIPE_SIGNATURE.to_owned(),
        VecDeque::from([many_v1]),
    );
    assert!(
        single_verifier
            .verify_context(&mut extra_ctx)
            .unwrap()
            .is_some()
    );
    assert!(single_verifier.verify_context_hook(&mut extra_ctx).is_ok());
    let mut stack_dup_ctx: Context = no_sig_ctx;
    stack_dup_ctx.get_mut_request().get_mut_headers().insert(
        HEADER_STRIPE_SIGNATURE.to_owned(),
        VecDeque::from([format!("t={ts_s},v1={good_hex},v1={good_hex}")]),
    );
    assert!(
        single_verifier
            .verify_context_at(&mut stack_dup_ctx, now)
            .unwrap()
            .is_some()
    );
    let multi_cfg: WebhookConfig = WebhookConfig::default()
        .with_endpoint(
            WebhookEndpoint::github(
                "/gh",
                vec![
                    WebhookSecret::new("g1", b"gk".to_vec()),
                    WebhookSecret::new("g2", b"gk".to_vec()),
                ],
            )
            .with_timestamp_header("X-Ts", Some(".".to_owned()))
            .with_tolerance_secs(60)
            .with_replay_ttl_secs(0),
        )
        .with_endpoint(
            WebhookEndpoint::new(
                "/raw",
                "x-sig",
                WebhookScheme::Hex { prefix: None },
                vec![WebhookSecret::new("r1", b"rk".to_vec())],
            )
            .with_timestamp_header("X-Ts", None)
            .with_tolerance_secs(0)
            .with_replay_ttl_secs(0),
        )
        .with_endpoint(
            WebhookEndpoint::stripe(
                "/stripe-ts",
                vec![WebhookSecret::new("st1", b"sk".to_vec())],
            )
            .with_tolerance_secs(60)
            .with_replay_ttl_secs(0),
        )
        .with_endpoint(
            WebhookEndpoint::shopify("/shop", vec![WebhookSecret::new("sh1", b"shk".to_vec())])
                .with_tolerance_secs(60)
                .with_replay_ttl_secs(0),
        );
    let multi_verifier: WebhookVerifier = WebhookVerifier::new(multi_cfg);
    let mut gh_bad_prefix: Context = Context::default();
    gh_bad_prefix
        .get_mut_request()
        .set_path("/gh".to_owned())
        .set_body(body.to_vec());
    gh_bad_prefix.get_mut_request().get_mut_headers().insert(
        HEADER_GITHUB_SIGNATURE_256.to_owned(),
        VecDeque::from(["wrong=abc".to_owned()]),
    );
    assert_eq!(
        multi_verifier.verify_context_at(&mut gh_bad_prefix, now),
        Err(WebhookRejectReason::MalformedSignature)
    );
    let mut gh_bad_hex: Context = gh_bad_prefix.clone();
    gh_bad_hex.get_mut_request().get_mut_headers().insert(
        HEADER_GITHUB_SIGNATURE_256.to_owned(),
        VecDeque::from(["sha256=nothex".to_owned()]),
    );
    assert_eq!(
        multi_verifier.verify_context_at(&mut gh_bad_hex, now),
        Err(WebhookRejectReason::MalformedSignature)
    );
    let gh_mac: [u8; 32] = HmacSha256Key::new(b"gk").sign_parts(&[ts_s.as_bytes(), b".", body]);
    let mut gh_no_ts: Context = gh_bad_prefix.clone();
    gh_no_ts.get_mut_request().get_mut_headers().insert(
        HEADER_GITHUB_SIGNATURE_256.to_owned(),
        VecDeque::from([format!(
            "sha256={}",
            WebhookVerifier::encode_hex_32(&gh_mac)
        )]),
    );
    assert_eq!(
        multi_verifier.verify_context_at(&mut gh_no_ts, now),
        Err(WebhookRejectReason::MissingTimestamp)
    );
    let mut gh_bad_ts: Context = gh_no_ts.clone();
    gh_bad_ts
        .get_mut_request()
        .get_mut_headers()
        .insert("x-ts".to_owned(), VecDeque::from(["nan".to_owned()]));
    assert_eq!(
        multi_verifier.verify_context_at(&mut gh_bad_ts, now),
        Err(WebhookRejectReason::MissingTimestamp)
    );
    let mut gh_old_ts: Context = gh_no_ts.clone();
    gh_old_ts
        .get_mut_request()
        .get_mut_headers()
        .insert("x-ts".to_owned(), VecDeque::from(["10".to_owned()]));
    assert_eq!(
        multi_verifier.verify_context_at(&mut gh_old_ts, now),
        Err(WebhookRejectReason::TimestampOutOfRange)
    );
    let mut gh_ok: Context = gh_no_ts;
    gh_ok
        .get_mut_request()
        .get_mut_headers()
        .insert("x-ts".to_owned(), VecDeque::from([ts_s.clone()]));
    gh_ok.get_mut_request().get_mut_headers().insert(
        HEADER_GITHUB_DELIVERY.to_owned(),
        VecDeque::from(["   ".to_owned()]),
    );
    assert!(
        multi_verifier
            .verify_context_at(&mut gh_ok, now)
            .unwrap()
            .is_some()
    );
    let _: Result<Option<WebhookEvent>, WebhookRejectReason> =
        multi_verifier.verify_context(&mut gh_ok);
    let mut raw_ctx: Context = Context::default();
    raw_ctx
        .get_mut_request()
        .set_path("/raw".to_owned())
        .set_body(body.to_vec());
    raw_ctx.get_mut_request().get_mut_headers().insert(
        "x-sig".to_owned(),
        VecDeque::from([WebhookVerifier::encode_hex_32(&[0x99u8; 32])]),
    );
    raw_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert("x-ts".to_owned(), VecDeque::from([ts_s]));
    assert_eq!(
        multi_verifier.verify_context_at(&mut raw_ctx, now),
        Err(WebhookRejectReason::InvalidSignature)
    );
    let mut shop_bad: Context = Context::default();
    shop_bad
        .get_mut_request()
        .set_path("/shop".to_owned())
        .set_body(body.to_vec());
    shop_bad.get_mut_request().get_mut_headers().insert(
        HEADER_SHOPIFY_HMAC_SHA256.to_owned(),
        VecDeque::from(["bad_b64".to_owned()]),
    );
    assert_eq!(
        multi_verifier.verify_context(&mut shop_bad),
        Err(WebhookRejectReason::MalformedSignature)
    );
    assert!(parse_ascii_u64(b"").is_none());
    assert!(parse_ascii_u64(b"123456789012345678901").is_none());
    assert!(parse_ascii_u64(b"1234a").is_none());
    assert_eq!(parse_ascii_u64(b"18446744073709551615"), Some(u64::MAX));
    assert!(parse_ascii_u64(b"1844674407370955161a").is_none());
    assert!(parse_ascii_u64(b"18446744073709551616").is_none());
    assert!(parse_ascii_u64(b"99999999999999999999").is_none());
    let valid_b64: String = WebhookVerifier::encode_base64_32(&[0x5Au8; 32]);
    let mut bad_first: Vec<u8> = valid_b64.as_bytes().to_vec();
    bad_first[0] = b'!';
    let bad_first_str: String = String::from_utf8(bad_first).unwrap();
    assert!(WebhookVerifier::decode_base64_32(&bad_first_str).is_none());
    let mut bad_second: Vec<u8> = valid_b64.as_bytes().to_vec();
    bad_second[16] = b'!';
    let bad_second_str: String = String::from_utf8(bad_second).unwrap();
    assert!(WebhookVerifier::decode_base64_32(&bad_second_str).is_none());
    let mut bad_tail: Vec<u8> = valid_b64.as_bytes().to_vec();
    bad_tail[35] = b'!';
    let bad_tail_str: String = String::from_utf8(bad_tail).unwrap();
    assert!(WebhookVerifier::decode_base64_32(&bad_tail_str).is_none());
    let mut diff_hi: [u8; 32] = [0x5Au8; 32];
    diff_hi[20] ^= 1;
    assert!(!WebhookVerifier::constant_time_eq(&[0x5Au8; 32], &diff_hi));
    assert!(!WebhookVerifier::constant_time_eq(
        b"12345678a",
        b"12345678b"
    ));
    assert!(!WebhookVerifier::constant_time_eq(b"12345678", b"12345679"));
}

#[test]
fn bench_webhook_precomputed_hmac_verification() {
    let key: HmacSha256Key = HmacSha256Key::new(b"whsec_production_signing_secret_001");
    let ts: &[u8] = b"1750000000";
    let body: &[u8] =
        b"{\"id\":\"evt_1234567890\",\"type\":\"payment_intent.succeeded\",\"amount\":9900}";
    let expected: [u8; 32] = key.sign_parts(&[ts, b".", body]);
    let hex_sig: String = WebhookVerifier::encode_hex_32(&expected);
    let iters: usize = 300_000;
    let start: Instant = Instant::now();
    let mut verified: usize = 0;
    for _ in 0..iters {
        let computed: [u8; 32] = key.sign_parts(&[black_box(ts), b".", black_box(body)]);
        let provided: [u8; 32] = WebhookVerifier::decode_hex_32(black_box(&hex_sig)).unwrap();
        if WebhookVerifier::constant_time_eq(&computed, &provided) {
            verified += 1;
        }
    }
    let elapsed_ns: u128 = start.elapsed().as_nanos();
    let ns_per_op: f64 = elapsed_ns as f64 / iters as f64;
    let ops_per_sec: f64 = 1e9 / ns_per_op;
    assert_eq!(verified, iters);
    println!(
        "[bench] webhook precomputed HMAC-SHA256 + hex decode + ct_eq: {:.2} ns/op ({:.2}M ops/sec)",
        ns_per_op,
        ops_per_sec / 1e6
    );
}

#[test]
fn webhook_wave14_large_headers_and_prefix_prefilter_coverage() {
    let mut headers: RequestHeaders = RequestHeaders::default();
    for i in 0..24usize {
        let mut q: VecDeque<String> = VecDeque::new();
        q.push_back(format!("val-{i}"));
        headers.insert(format!("x-extra-{i}"), q);
    }
    let mut sig_q: VecDeque<String> = VecDeque::new();
    sig_q.push_back("sig-latest".to_owned());
    headers.insert("x-hub-signature-256".to_owned(), sig_q);
    assert_eq!(
        find_header_back_ref(&headers, "x-hub-signature-256"),
        Some("sig-latest")
    );
    assert_eq!(find_header_back_ref(&headers, "x-absent"), None);

    let root_cfg: WebhookConfig = WebhookConfig::default().with_endpoint(WebhookEndpoint::github(
        "/",
        vec![WebhookSecret::new(
            "root",
            b"root-secret-0123456789".to_vec(),
        )],
    ));
    let root_verifier: WebhookVerifier = WebhookVerifier::new(root_cfg);
    assert!(root_verifier.match_endpoint("/any/path").is_some());

    let multi_cfg: WebhookConfig = WebhookConfig::default()
        .with_endpoint(WebhookEndpoint::github(
            "/webhooks/payments",
            vec![WebhookSecret::new("pay", b"pay-secret-0123456789".to_vec())],
        ))
        .with_endpoint(WebhookEndpoint::github(
            "/hooks",
            vec![WebhookSecret::new(
                "hook",
                b"hook-secret-0123456789".to_vec(),
            )],
        ));
    let multi_verifier: WebhookVerifier = WebhookVerifier::new(multi_cfg);
    assert!(multi_verifier.match_endpoint("/").is_none());
    assert!(multi_verifier.match_endpoint("/zzz/nope").is_none());
    assert!(multi_verifier.match_endpoint("/wrong/path").is_none());
    assert!(multi_verifier.match_endpoint("/hooks/ok").is_some());
    assert!(
        multi_verifier
            .match_endpoint("/webhooks/payments/ok")
            .is_some()
    );

    let single_cfg: WebhookConfig =
        WebhookConfig::default().with_endpoint(WebhookEndpoint::github(
            "/webhooks",
            vec![WebhookSecret::new(
                "s",
                b"single-secret-0123456789".to_vec(),
            )],
        ));
    let single_verifier: WebhookVerifier = WebhookVerifier::new(single_cfg);
    assert!(single_verifier.match_endpoint("/wrong/path").is_none());
    assert!(single_verifier.match_endpoint("/webhooks-other").is_none());

    let mut small_hdrs: RequestHeaders = RequestHeaders::default();
    small_hdrs.insert(
        "x-sig-same-length-1".to_owned(),
        VecDeque::from(["nope".to_owned()]),
    );
    small_hdrs.insert(
        "x-hub-signature-256".to_owned(),
        VecDeque::from(["sig1".to_owned()]),
    );
    assert_eq!(
        find_header_back_ref(&small_hdrs, "x-hub-signature-256"),
        Some("sig1")
    );
    assert_eq!(find_header_back_ref(&small_hdrs, "x-missing"), None);

    let mut small_ts_id: RequestHeaders = RequestHeaders::default();
    small_ts_id.insert("x-aa".to_owned(), VecDeque::from(["0".to_owned()]));
    small_ts_id.insert("x-bb".to_owned(), VecDeque::from(["1".to_owned()]));
    small_ts_id.insert("x-cc".to_owned(), VecDeque::from(["2".to_owned()]));
    small_ts_id.insert("x-diff-len".to_owned(), VecDeque::from(["3".to_owned()]));
    let ext_miss: ExtractedWebhookHeaders<'_> =
        extract_webhook_headers(&small_ts_id, "x-ss", Some("x-tt"), Some("x-ii"));
    assert!(ext_miss.signature.is_none());
    let ext_miss_none: ExtractedWebhookHeaders<'_> =
        extract_webhook_headers(&small_ts_id, "x-ss", None, None);
    assert!(ext_miss_none.signature.is_none());

    let ext_large_none: ExtractedWebhookHeaders<'_> =
        extract_webhook_headers(&headers, "x-missing-sig", Some("x-ts"), Some("x-id"));
    assert!(ext_large_none.signature.is_none());
    headers.insert("x-ts".to_owned(), VecDeque::from(["12345".to_owned()]));
    headers.insert("x-id".to_owned(), VecDeque::from(["evt-1".to_owned()]));
    let ext_large_all: ExtractedWebhookHeaders<'_> =
        extract_webhook_headers(&headers, "x-hub-signature-256", Some("x-ts"), Some("x-id"));
    assert_eq!(ext_large_all.signature, Some("sig-latest"));
    assert_eq!(ext_large_all.timestamp, Some("12345"));
    assert_eq!(ext_large_all.delivery_id, Some("evt-1"));
    let ext_large_sig_only: ExtractedWebhookHeaders<'_> =
        extract_webhook_headers(&headers, "x-hub-signature-256", None, None);
    assert_eq!(ext_large_sig_only.signature, Some("sig-latest"));

    let b20_a: [u8; 20] = [0xAB; 20];
    let mut b20_b: [u8; 20] = [0xAB; 20];
    assert!(WebhookVerifier::constant_time_eq(&b20_a, &b20_b));
    b20_b[19] ^= 1;
    assert!(!WebhookVerifier::constant_time_eq(&b20_a, &b20_b));

    let b40_a: [u8; 40] = [0xCD; 40];
    let mut b40_b: [u8; 40] = [0xCD; 40];
    assert!(WebhookVerifier::constant_time_eq(&b40_a, &b40_b));
    b40_b[35] ^= 1;
    assert!(!WebhookVerifier::constant_time_eq(&b40_a, &b40_b));

    let short_pfx_cfg: WebhookConfig =
        WebhookConfig::default().with_endpoint(WebhookEndpoint::github(
            "/a",
            vec![WebhookSecret::new(
                "short",
                b"short-secret-01234567".to_vec(),
            )],
        ));
    let short_verifier: WebhookVerifier = WebhookVerifier::new(short_pfx_cfg);
    assert!(short_verifier.match_endpoint("/a/hook").is_some());
    assert!(short_verifier.match_endpoint("/b/hook").is_none());

    assert_eq!(parse_ascii_u64(b"a234567890"), None);
    assert_eq!(parse_ascii_u64(b"12345678a0"), None);
    assert_eq!(parse_ascii_u64(b"123456789a"), None);

    let mut ev_ctx: Context = Context::default();
    let sl_ev_key: String = "z".repeat(ATTR_WEBHOOK_EVENT_MAP_KEY.len());
    ev_ctx.set_attribute("x", 1u8);
    ev_ctx.get_mut_attributes().insert(sl_ev_key, Arc::new(1u8));
    store_webhook_event_ref(&mut ev_ctx, "/wh/a", "sec-1", Some(10), Some("d1"), 5);
    ev_ctx
        .get_mut_attributes()
        .insert(ATTR_WEBHOOK_EVENT_MAP_KEY.to_owned(), Arc::new(1u8));
    store_webhook_event_ref(&mut ev_ctx, "/wh/a", "sec-1", Some(10), Some("d1"), 5);
    store_webhook_event_ref(&mut ev_ctx, "/wh/a", "sec-1", Some(10), Some("d1"), 5);
    store_webhook_event_ref(&mut ev_ctx, "/wh/b", "sec-2", Some(11), Some("d2"), 6);
    store_webhook_event_ref(&mut ev_ctx, "/wh/b", "sec-2", Some(12), None, 7);
    store_webhook_event_ref(&mut ev_ctx, "/wh/b", "sec-2", Some(13), Some("d3"), 8);
    let held_ev: ArcAnySendSync = Arc::clone(
        ev_ctx
            .get_attributes()
            .get(ATTR_WEBHOOK_EVENT_MAP_KEY)
            .unwrap(),
    );
    store_webhook_event_ref(&mut ev_ctx, "/wh/c", "sec-3", Some(14), Some("d4"), 9);
    drop(held_ev);
    let mut ev_big: Context = Context::default();
    for i in 0..20usize {
        ev_big.set_attribute(format!("wb-{i}"), i);
    }
    store_webhook_event_ref(&mut ev_big, "/wh/a", "sec-1", None, None, 1);
    store_webhook_event_ref(&mut ev_big, "/wh/b", "sec-2", Some(1), Some("d"), 2);

    let digest: [u8; 32] = WebhookVerifier::hmac_sha256(b"key", b"msg");
    let hex_str: String = WebhookVerifier::encode_hex_32(&digest);
    let b64_str: String = WebhookVerifier::encode_base64_32(&digest);
    assert_eq!(
        WebhookVerifier::decode_hex_32(&format!(" {hex_str} ")),
        Some(digest)
    );
    assert_eq!(
        WebhookVerifier::decode_hex_32(&format!("{hex_str} ")),
        Some(digest)
    );
    assert_eq!(
        WebhookVerifier::decode_hex_32(&format!(" {}", &hex_str[..63])),
        None
    );
    assert_eq!(
        WebhookVerifier::decode_hex_32(&format!("{} ", &hex_str[..63])),
        None
    );
    assert_eq!(WebhookVerifier::decode_hex_32(""), None);
    assert_eq!(
        WebhookVerifier::decode_base64_32(&format!(" {b64_str} ")),
        Some(digest)
    );
    assert_eq!(
        WebhookVerifier::decode_base64_32(&format!("{b64_str} ")),
        Some(digest)
    );
    assert_eq!(WebhookVerifier::decode_base64_32(""), None);

    let stripe_sec: &[u8] = b"whsec_test_secret_1234567890";
    let stripe_cfg: WebhookConfig =
        WebhookConfig::default().with_endpoint(WebhookEndpoint::stripe(
            "/stripe",
            vec![WebhookSecret::new("s1", stripe_sec.to_vec())],
        ));
    let stripe_v: WebhookVerifier = WebhookVerifier::new(stripe_cfg);
    let ts: u64 = 1_700_000_000;
    let body: &[u8] = b"{\"ok\":true}";
    let signed_payload: Vec<u8> = format!("{ts}.{}", from_utf8(body).unwrap()).into_bytes();
    let stripe_mac: [u8; 32] = WebhookVerifier::hmac_sha256(stripe_sec, &signed_payload);
    let stripe_hex: String = WebhookVerifier::encode_hex_32(&stripe_mac);
    let spaced_sig: String = format!(" t = {ts} , t = {ts} , v1 = {stripe_hex} , ");
    let mut s_hdrs: RequestHeaders = RequestHeaders::default();
    s_hdrs.insert("stripe-signature".to_owned(), VecDeque::from([spaced_sig]));
    let s_ep: &CompiledEndpoint = stripe_v.match_endpoint("/stripe/events").unwrap();
    let s_res: Result<WebhookEvent, WebhookRejectReason> =
        s_ep.verify_at(&s_hdrs, body, ts, &stripe_v.replay_cache);
    assert!(s_res.is_ok());
    let edge_sig: String = format!("=bad,,t=,t={ts} ,v1={stripe_hex}");
    let mut s_hdrs2: RequestHeaders = RequestHeaders::default();
    s_hdrs2.insert("stripe-signature".to_owned(), VecDeque::from([edge_sig]));
    let s_res2: Result<WebhookEvent, WebhookRejectReason> =
        s_ep.verify_at(&s_hdrs2, body, ts, &stripe_v.replay_cache);
    assert!(s_res2.is_err());
}
