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
        let wire: ResponseData = ctx.get_mut_response().build();
        let _: Result<(), ResponseError> = stream.try_send(&wire).await;
        Status::Continue
    }
}

async fn start_server(server: &mut Server) -> Result<(ServerControlHook, u16), String> {
    let listener: TcpListener =
        TcpListener::bind(("127.0.0.1", 0)).map_err(|e: io::Error| format!("bind failed: {e}"))?;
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
        encode_hex_32(&sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        encode_hex_32(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        encode_hex_32(&sha256(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    let case1_key: [u8; 20] = [0x0bu8; 20];
    let case1_mac: [u8; 32] = hmac_sha256(&case1_key, b"Hi There");
    assert_eq!(
        encode_hex_32(&case1_mac),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    let case2_mac: [u8; 32] = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
    assert_eq!(
        encode_hex_32(&case2_mac),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    let case3_key: [u8; 20] = [0xaau8; 20];
    let case3_data: [u8; 50] = [0xddu8; 50];
    let case3_mac: [u8; 32] = hmac_sha256(&case3_key, &case3_data);
    assert_eq!(
        encode_hex_32(&case3_mac),
        "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
    );
    let case4_key: [u8; 25] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
    ];
    let case4_data: [u8; 50] = [0xcdu8; 50];
    let case4_mac: [u8; 32] = hmac_sha256(&case4_key, &case4_data);
    assert_eq!(
        encode_hex_32(&case4_mac),
        "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
    );
    let case6_key: [u8; 131] = [0xaau8; 131];
    let case6_mac: [u8; 32] = hmac_sha256(
        &case6_key,
        b"Test Using Larger Than Block-Size Key - Hash Key First",
    );
    assert_eq!(
        encode_hex_32(&case6_mac),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );
    let case7_mac: [u8; 32] = hmac_sha256(
        &case6_key,
        b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.",
    );
    assert_eq!(
        encode_hex_32(&case7_mac),
        "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
    );
    let split_mac: [u8; 32] =
        HmacSha256Key::new(b"Jefe").sign_parts(&[b"what do ya ", b"want for ", b"nothing?"]);
    assert_eq!(split_mac, case2_mac);
    assert!(constant_time_eq(&case1_mac, &case1_mac));
    assert!(!constant_time_eq(&case1_mac, &case2_mac));
    assert!(!constant_time_eq(&case1_mac, &case1_mac[..31]));
    let b64: String = encode_base64_32(&case1_mac);
    assert_eq!(decode_base64_32(&b64), Some(case1_mac));
    assert_eq!(decode_base64_32(b64.trim_end_matches('=')), Some(case1_mac));
    assert_eq!(decode_hex_32(&encode_hex_32(&case2_mac)), Some(case2_mac));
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
        encode_hex_32(&[0x11u8; 32]),
        encode_hex_32(&stripe_sig)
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
        VecDeque::from([format!("t={stale_ts_str},v1={}", encode_hex_32(&stale_sig))]),
    );
    assert_eq!(
        verifier.verify_context_at(&mut stale_ctx, now),
        Err(WebhookRejectReason::TimestampOutOfRange)
    );
    let gh_sig: [u8; 32] = hmac_sha256(b"gh_secret_123", body);
    let mut gh_ctx: Context = Context::default();
    gh_ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/webhooks/github".to_owned())
        .set_body(body.to_vec());
    gh_ctx.get_mut_request().get_mut_headers().insert(
        HEADER_GITHUB_SIGNATURE_256.to_owned(),
        VecDeque::from([format!("sha256={}", encode_hex_32(&gh_sig))]),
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
    let shop_sig: [u8; 32] = hmac_sha256(b"shop_secret_456", body);
    let mut shop_ctx: Context = Context::default();
    shop_ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/webhooks/shopify".to_owned())
        .set_body(body.to_vec());
    shop_ctx.get_mut_request().get_mut_headers().insert(
        HEADER_SHOPIFY_HMAC_SHA256.to_owned(),
        VecDeque::from([encode_base64_32(&shop_sig)]),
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
    let now_str: String = webhook_now_secs().to_string();
    let mac: [u8; 32] = HmacSha256Key::new(b"whsec_live_rotation").sign_parts(&[
        now_str.as_bytes(),
        b".",
        body.as_bytes(),
    ]);
    let valid_req: String = format!(
        "POST /webhooks/stripe HTTP/1.1\r\nHost: 127.0.0.1\r\nStripe-Signature: t={now_str},v1={}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        encode_hex_32(&mac),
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
        encode_hex_32(&[0xAAu8; 32]),
        body.len()
    );
    let bad_resp: String = send_raw(port, &bad_req).await?;
    assert!(
        bad_resp.starts_with("HTTP/1.1 401 Unauthorized"),
        "got bad: {bad_resp}"
    );
    ctrl.shutdown().await;
    ctrl.wait().await;
    Ok(())
}

#[test]
fn bench_webhook_precomputed_hmac_verification() {
    let key: HmacSha256Key = HmacSha256Key::new(b"whsec_production_signing_secret_001");
    let ts: &[u8] = b"1750000000";
    let body: &[u8] =
        b"{\"id\":\"evt_1234567890\",\"type\":\"payment_intent.succeeded\",\"amount\":9900}";
    let expected: [u8; 32] = key.sign_parts(&[ts, b".", body]);
    let hex_sig: String = encode_hex_32(&expected);
    let iters: usize = 300_000;
    let start: Instant = Instant::now();
    let mut verified: usize = 0;
    for _ in 0..iters {
        let computed: [u8; 32] = key.sign_parts(&[black_box(ts), b".", black_box(body)]);
        let provided: [u8; 32] = decode_hex_32(black_box(&hex_sig)).unwrap();
        if constant_time_eq(&computed, &provided) {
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
