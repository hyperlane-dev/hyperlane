use super::*;

fn key_a() -> [u8; AEAD_KEY_LEN] {
    let mut k: [u8; AEAD_KEY_LEN] = [0u8; AEAD_KEY_LEN];
    let mut i: usize = 0;
    while i < AEAD_KEY_LEN {
        k[i] = (i as u8).wrapping_add(0x11);
        i += 1;
    }
    k
}

fn key_b() -> [u8; AEAD_KEY_LEN] {
    let mut k: [u8; AEAD_KEY_LEN] = [0u8; AEAD_KEY_LEN];
    let mut i: usize = 0;
    while i < AEAD_KEY_LEN {
        k[i] = (i as u8).wrapping_add(0x55);
        i += 1;
    }
    k
}

fn set_req_hdr(req: &mut Request, name: &str, value: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(name.to_owned(), dq);
}

async fn make_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res) = join!(TcpStream::connect(addr), listener.accept());
    let client: TcpStream = client_res.unwrap();
    let (server, _) = accept_res.unwrap();
    (Stream::new(server, RequestConfig::default(), false), client)
}

async fn read_wire(client: &mut TcpStream) -> String {
    let mut buf: Vec<u8> = vec![0u8; 4096];
    let n: usize = client.read(&mut buf).await.unwrap();
    String::from_utf8(buf[..n].to_vec()).unwrap()
}

#[test]
fn test_rfc8439_chacha20_block_and_aead_vectors() {
    let key_vec: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];
    let nonce_block: [u8; 12] = [
        0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
    ];
    let block: [u8; 64] = chacha20_block(&key_vec, 1, &nonce_block);
    assert_eq!(
        &block[0..16],
        &[
            0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20,
            0x71, 0xc4
        ]
    );
    assert_eq!(
        &block[48..64],
        &[
            0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9, 0xcb, 0xd0, 0x83, 0xe8, 0xa2, 0x50,
            0x3c, 0x4e
        ]
    );
    let aead_key: [u8; 32] = [
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e,
        0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d,
        0x9e, 0x9f,
    ];
    let aead_nonce: [u8; 12] = [
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    ];
    let aad: [u8; 12] = [
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
    ];
    let plaintext: &[u8] =
        b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_ct: [u8; 114] = [
        0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e,
        0xc2, 0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee,
        0x62, 0xd6, 0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda,
        0x92, 0x72, 0x8b, 0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6,
        0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c, 0x98, 0x03, 0xae,
        0xe3, 0x28, 0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85,
        0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc, 0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5,
        0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b, 0x61, 0x16,
    ];
    let expected_tag: [u8; 16] = [
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06,
        0x91,
    ];
    let sealed: Vec<u8> = aead_seal(&aead_key, &aead_nonce, &[&aad[..5], &aad[5..]], plaintext);
    assert_eq!(&sealed[..114], &expected_ct[..]);
    assert_eq!(&sealed[114..], &expected_tag[..]);
    let opened: Vec<u8> = aead_open(&aead_key, &aead_nonce, &[&aad[..]], &sealed).unwrap();
    assert_eq!(opened.as_slice(), plaintext);
    let mut tampered: Vec<u8> = sealed.clone();
    tampered[0] ^= 1;
    assert!(aead_open(&aead_key, &aead_nonce, &[&aad[..]], &tampered).is_none());
    let mut bad_tag: Vec<u8> = sealed;
    bad_tag[120] ^= 0x80;
    assert!(aead_open(&aead_key, &aead_nonce, &[&aad[..]], &bad_tag).is_none());
    let empty_sealed: Vec<u8> = aead_seal(&aead_key, &aead_nonce, &[b"0123456789abcdef"], b"");
    assert_eq!(empty_sealed.len(), AEAD_TAG_LEN);
    let empty_plain: Vec<u8> = aead_open(
        &aead_key,
        &aead_nonce,
        &[b"0123456789abcdef"],
        &empty_sealed,
    )
    .unwrap();
    assert!(empty_plain.is_empty());
    let big_aad: [u8; 20] = [7u8; 20];
    let multi_sealed: Vec<u8> = aead_seal(
        &aead_key,
        &aead_nonce,
        &[&big_aad[..4], &big_aad[4..]],
        b"ok",
    );
    assert_eq!(
        aead_open(&aead_key, &aead_nonce, &[&big_aad[..]], &multi_sealed).unwrap(),
        b"ok"
    );
}

#[test]
fn test_simd_and_b64url_and_envelope_parsers() {
    assert_eq!(find_byte_simd(b"abc;def", b';'), Some(3));
    assert_eq!(find_byte_simd(b"abcdef", b';'), None);
    assert_eq!(find_byte_simd(b"0123456789abcdef", b';'), None);
    assert_eq!(find_byte_simd(b"0123456789abcdef;tail", b';'), Some(16));
    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789abcde;", b';'),
        Some(31)
    );
    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789abcdef012345", b';'),
        None
    );
    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789abcdef01234;", b';'),
        Some(37)
    );

    assert!(!has_ctl_bytes_simd(b"clean-short"));
    assert!(has_ctl_bytes_simd(b"bad\rshort"));
    assert!(has_ctl_bytes_simd(b"bad\x7fshort"));
    assert!(!has_ctl_bytes_simd(b"0123456789abcdef"));
    assert!(has_ctl_bytes_simd(b"0123456789abcde\n"));
    assert!(!has_ctl_bytes_simd(
        b"0123456789abcdef0123456789abcdef012345"
    ));
    assert!(has_ctl_bytes_simd(
        b"0123456789abcdef0123456789abcdef0123\x7f5"
    ));

    for sample in [
        b"".as_slice(),
        b"f".as_slice(),
        b"fo".as_slice(),
        b"foo".as_slice(),
        b"foob".as_slice(),
        b"fooba".as_slice(),
        b"foobar".as_slice(),
        &[0xFF, 0xFE, 0xFD, 0x00, 0x01],
    ] {
        let enc: Vec<u8> = encode_b64url(sample);
        let dec: Vec<u8> = decode_b64url(&enc).unwrap();
        assert_eq!(dec.as_slice(), sample);
    }
    assert_eq!(decode_b64url(b"Zm9v==").unwrap(), b"foo");
    assert!(decode_b64url(b"A").is_none());
    assert!(decode_b64url(b"!!!!").is_none());
    assert!(decode_b64url(b"A!").is_none());
    assert!(decode_b64url(b"AB").is_none());
    assert!(decode_b64url(b"AB!").is_none());
    assert!(decode_b64url(b"ABB").is_none());

    let nonce: [u8; AEAD_NONCE_LEN] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    let mut nbuf: [MaybeUninit<u8>; NONCE_B64URL_LEN] =
        [const { MaybeUninit::uninit() }; NONCE_B64URL_LEN];
    let nb64: &str = encode_nonce_b64url_stack(&nonce, &mut nbuf);
    assert_eq!(decode_nonce_b64url(nb64), Some(nonce));
    assert!(decode_nonce_b64url("short").is_none());
    assert!(decode_nonce_b64url("!!!!!!!!!!!!!!!!").is_none());

    assert_eq!(
        parse_envelope_header("v1;kid=k-1;alg=chacha20poly1305"),
        Some(("k-1", None))
    );
    assert_eq!(
        parse_envelope_header("v1; ;kid=k-2;alg=ChaCha20Poly1305;mode=bin"),
        Some(("k-2", Some(PayloadWireMode::Binary)))
    );
    assert_eq!(
        parse_envelope_header("v1;kid=k-3;alg=chacha20poly1305;mode=b64u"),
        Some(("k-3", Some(PayloadWireMode::Base64Url)))
    );
    assert!(parse_envelope_header("v2;kid=k1;alg=chacha20poly1305").is_none());
    assert!(parse_envelope_header("v1;kid=;alg=chacha20poly1305").is_none());
    assert!(parse_envelope_header("v1;kid=k1;alg=aes256gcm").is_none());
    assert!(parse_envelope_header("v1;kid=k1;alg=chacha20poly1305;mode=hex").is_none());
    assert!(parse_envelope_header("v1;kid=k1;alg=chacha20poly1305;unknown=1").is_none());
    assert!(parse_envelope_header("kid=k1;alg=chacha20poly1305").is_none());
    assert!(parse_envelope_header("v1;alg=chacha20poly1305").is_none());

    let mut ubuf: [MaybeUninit<u8>; U64_STACK_CAP] =
        [const { MaybeUninit::uninit() }; U64_STACK_CAP];
    assert_eq!(format_u64_stack(0, &mut ubuf), "0");
    assert_eq!(format_u64_stack(42, &mut ubuf), "42");
    assert_eq!(format_u64_stack(12345, &mut ubuf), "12345");
}

#[test]
fn test_config_validation_presets_and_route_matching() {
    let active: PayloadEncryptKey = PayloadEncryptKey::new("k-active", key_a());
    let grace: PayloadEncryptKey = PayloadEncryptKey::new("k-grace", key_b());

    let errs: Vec<PayloadEncryptError> = vec![
        PayloadEncryptEngine::compile(PayloadEncryptConfig::new(PayloadEncryptKey::new(
            "",
            key_a(),
        )))
        .err()
        .unwrap(),
        PayloadEncryptEngine::compile(PayloadEncryptConfig::new(PayloadEncryptKey::new(
            "bad kid!",
            key_a(),
        )))
        .err()
        .unwrap(),
        PayloadEncryptEngine::compile(PayloadEncryptConfig::new(PayloadEncryptKey::new(
            "a".repeat(65),
            key_a(),
        )))
        .err()
        .unwrap(),
        PayloadEncryptEngine::compile(PayloadEncryptConfig::new(PayloadEncryptKey::new(
            "zero",
            [0u8; AEAD_KEY_LEN],
        )))
        .err()
        .unwrap(),
        PayloadEncryptEngine::compile(
            PayloadEncryptConfig::new(active.clone()).with_grace_key(active.clone()),
        )
        .err()
        .unwrap(),
        PayloadEncryptEngine::compile(
            PayloadEncryptConfig::new(active.clone())
                .with_grace_key(PayloadEncryptKey::new("g-zero", [0u8; AEAD_KEY_LEN])),
        )
        .err()
        .unwrap(),
        PayloadEncryptEngine::compile(
            PayloadEncryptConfig::new(active.clone())
                .with_grace_key(PayloadEncryptKey::new("bad;kid", key_b())),
        )
        .err()
        .unwrap(),
        PayloadEncryptEngine::compile(
            PayloadEncryptConfig::new(active.clone()).with_enc_header(""),
        )
        .err()
        .unwrap(),
        PayloadEncryptEngine::compile(
            PayloadEncryptConfig::new(active.clone()).with_nonce_header("bad header"),
        )
        .err()
        .unwrap(),
        PayloadEncryptEngine::compile(
            PayloadEncryptConfig::new(active.clone())
                .with_tenant_aad_header(Some("bad\rheader".to_owned())),
        )
        .err()
        .unwrap(),
        PayloadEncryptEngine::compile(
            PayloadEncryptConfig::new(active.clone()).with_max_ciphertext_bytes(8),
        )
        .err()
        .unwrap(),
        PayloadEncryptEngine::compile(
            PayloadEncryptConfig::new(active.clone()).with_replay_window_secs(0),
        )
        .err()
        .unwrap(),
        PayloadEncryptEngine::compile(
            PayloadEncryptConfig::new(active.clone()).with_replay_shard_capacity(0),
        )
        .err()
        .unwrap(),
        PayloadEncryptEngine::compile(
            PayloadEncryptConfig::new(active.clone()).with_protected_paths(["no-slash"]),
        )
        .err()
        .unwrap(),
        PayloadEncryptEngine::compile(
            PayloadEncryptConfig::new(active.clone()).with_exempt_prefixes(["/bad path"]),
        )
        .err()
        .unwrap(),
        PayloadEncryptEngine::compile(
            PayloadEncryptConfig::new(active.clone()).with_reject_content_type("bad\r\nct"),
        )
        .err()
        .unwrap(),
        PayloadEncryptError::AlreadyInitialized,
    ];
    for err in &errs {
        assert!(!err.to_string().is_empty());
    }

    for preset in [
        PayloadEncryptPreset::PciStrict,
        PayloadEncryptPreset::KeyRotationGrace,
        PayloadEncryptPreset::ResponseSealOnly,
        PayloadEncryptPreset::OpportunisticGateway,
        PayloadEncryptPreset::MonitorAudit,
    ] {
        let cfg: PayloadEncryptConfig = PayloadEncryptConfig::from_preset(preset, active.clone());
        let eng: PayloadEncryptEngine = PayloadEncryptEngine::compile(cfg).unwrap();
        assert_eq!(eng.active_kid(), "k-active");
    }
    let rot_cfg: PayloadEncryptConfig =
        PayloadEncryptConfig::key_rotation_grace(active.clone(), [grace.clone()]);
    let rot_eng: PayloadEncryptEngine = PayloadEncryptEngine::compile(rot_cfg).unwrap();
    assert_eq!(rot_eng.mode(), PayloadEncryptMode::RequireEncrypted);
    assert_eq!(rot_eng.wire_mode(), PayloadWireMode::Binary);

    let route_eng: PayloadEncryptEngine = PayloadEncryptEngine::compile(
        PayloadEncryptConfig::new(active.clone())
            .with_protected_paths([
                "/", "/p1", "/p2", "/p3", "/p4", "/p5", "/p6", "/p7", "/p8", "/p9", "/p9",
            ])
            .with_protected_prefixes(["/api", "/api", "/v2"])
            .with_exempt_paths(["/healthz", "/a"])
            .with_exempt_prefixes(["/public", "/"]),
    )
    .unwrap();
    assert!(!route_eng.is_route_protected("/healthz"));
    assert!(!route_eng.is_route_protected("/anything"));

    let route_eng2: PayloadEncryptEngine = PayloadEncryptEngine::compile(
        PayloadEncryptConfig::new(active.clone())
            .with_protected_paths(["/", "/pay", "/pay/"])
            .with_protected_prefixes(["/api/v1"])
            .with_exempt_paths(["/a", "/b"])
            .with_exempt_prefixes(["/pub"]),
    )
    .unwrap();
    assert!(route_eng2.is_route_protected("/"));
    assert!(route_eng2.is_route_protected("///"));
    assert!(route_eng2.is_route_protected(""));
    assert!(route_eng2.is_route_protected("/pay?x=1"));
    assert!(route_eng2.is_route_protected("/api/v1/orders"));
    assert!(!route_eng2.is_route_protected("/api/v10/orders"));
    assert!(!route_eng2.is_route_protected("/api"));
    assert!(!route_eng2.is_route_protected("/a"));
    assert!(!route_eng2.is_route_protected("/pub/doc"));
    assert!(!route_eng2.is_route_protected("/other"));

    let route_set_eng: PayloadEncryptEngine =
        PayloadEncryptEngine::compile(PayloadEncryptConfig::new(active).with_protected_paths([
            "/e1", "/e2", "/e3", "/e4", "/e5", "/e6", "/e7", "/e8", "/e9",
        ]))
        .unwrap();
    assert!(route_set_eng.is_route_protected("/e5"));
    assert!(!route_set_eng.is_route_protected("/e0"));
    assert!(!route_set_eng.is_route_protected("/xx"));
}

#[test]
fn test_encrypt_decrypt_rotation_aad_replay_and_modes() {
    let active: PayloadEncryptKey = PayloadEncryptKey::new("k2", key_a());
    let grace: PayloadEncryptKey = PayloadEncryptKey::new("k1", key_b());
    let engine: PayloadEncryptEngine = PayloadEncryptEngine::compile(
        PayloadEncryptConfig::key_rotation_grace(active.clone(), [grace.clone()])
            .with_tenant_aad_header(Some("x-tenant".to_owned()))
            .with_max_ciphertext_bytes(256)
            .with_replay_shard_capacity(2)
            .with_exempt_paths(["/healthz"])
            .with_protected_prefixes(["/api"]),
    )
    .unwrap();

    for m in [
        Method::Get,
        Method::Post,
        Method::Put,
        Method::Delete,
        Method::Patch,
        Method::Head,
        Method::Options,
        Method::Connect,
        Method::Trace,
        Method::Unknown("PURGE".to_owned()),
    ] {
        assert!(!method_aad_bytes(&m).is_empty());
    }

    let (enc_h, nonce_h, body): (String, String, Vec<u8>) =
        engine.encrypt_payload(&Method::Post, "/api/pay", Some("t1"), b"secret-data", None);
    let plain_direct: Vec<u8> = engine
        .decrypt_payload(
            &enc_h,
            &nonce_h,
            &Method::Post,
            "/api/pay",
            Some("t1"),
            &body,
        )
        .unwrap();
    assert_eq!(plain_direct.as_slice(), b"secret-data");
    assert!(
        engine
            .decrypt_payload(
                &enc_h,
                &nonce_h,
                &Method::Post,
                "/api/pay",
                Some("t2"),
                &body
            )
            .is_none()
    );
    assert!(
        engine
            .decrypt_payload(
                &enc_h,
                &nonce_h,
                &Method::Get,
                "/api/pay",
                Some("t1"),
                &body
            )
            .is_none()
    );
    assert!(
        engine
            .decrypt_payload(&enc_h, &nonce_h, &Method::Post, "/api/pay", None, &body)
            .is_none()
    );
    assert!(
        engine
            .decrypt_payload(
                "bad",
                &nonce_h,
                &Method::Post,
                "/api/pay",
                Some("t1"),
                &body
            )
            .is_none()
    );
    assert!(
        engine
            .decrypt_payload(&enc_h, "bad", &Method::Post, "/api/pay", Some("t1"), &body)
            .is_none()
    );
    assert!(
        engine
            .decrypt_payload(
                "v1;kid=nope;alg=chacha20poly1305",
                &nonce_h,
                &Method::Post,
                "/api/pay",
                Some("t1"),
                &body,
            )
            .is_none()
    );
    assert!(
        engine
            .decrypt_payload(
                &enc_h,
                &nonce_h,
                &Method::Post,
                "/api/pay",
                Some("t1"),
                b"short"
            )
            .is_none()
    );

    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_method(Method::Post)
        .set_path("/api/pay".to_owned())
        .set_body(body.clone());
    set_req_hdr(ctx.get_mut_request(), HEADER_PAYLOAD_ENC, &enc_h);
    set_req_hdr(ctx.get_mut_request(), HEADER_PAYLOAD_NONCE, &nonce_h);
    set_req_hdr(ctx.get_mut_request(), "x-tenant", "t1");
    set_req_hdr(ctx.get_mut_request(), CONTENT_LENGTH, "99");
    assert_eq!(
        engine.evaluate_request_sync(&mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(ctx.get_request().get_body().as_slice(), b"secret-data");
    assert!(
        ctx.get_request()
            .get_headers()
            .get(HEADER_PAYLOAD_ENC)
            .is_none()
    );
    let sum1: PayloadEncryptSummary = PayloadEncryptPlugin::summary(&ctx).unwrap();
    assert_eq!(sum1.get_decision(), PayloadEncryptDecision::Decrypted);
    assert!(sum1.get_request_decrypted());
    assert!(!sum1.get_used_grace_key());
    assert_eq!(sum1.get_request_plaintext_bytes(), 11);

    ctx.get_mut_response().set_body(b"resp-ok");
    assert_eq!(engine.apply_response_sync(&mut ctx), Status::Continue);
    let resp_enc: String = ctx
        .get_response()
        .get_headers()
        .get(HEADER_PAYLOAD_ENC)
        .unwrap()
        .back()
        .unwrap()
        .clone();
    let resp_nonce: String = ctx
        .get_response()
        .get_headers()
        .get(HEADER_PAYLOAD_NONCE)
        .unwrap()
        .back()
        .unwrap()
        .clone();
    let dec_resp: Vec<u8> = engine
        .decrypt_payload(
            &resp_enc,
            &resp_nonce,
            &Method::Post,
            "/api/pay",
            Some("t1"),
            ctx.get_response().get_body().as_slice(),
        )
        .unwrap();
    assert_eq!(dec_resp.as_slice(), b"resp-ok");
    let sum_after: PayloadEncryptSummary = PayloadEncryptPlugin::summary(&ctx).unwrap();
    assert!(sum_after.get_response_encrypted());

    ctx.get_mut_request().set_body(body);
    set_req_hdr(ctx.get_mut_request(), HEADER_PAYLOAD_ENC, &enc_h);
    set_req_hdr(ctx.get_mut_request(), HEADER_PAYLOAD_NONCE, &nonce_h);
    assert_eq!(engine.evaluate_request_sync(&mut ctx), None);
    assert_eq!(
        PayloadEncryptPlugin::summary(&ctx).unwrap().get_decision(),
        PayloadEncryptDecision::RejectedReplayNonce
    );
    assert_eq!(
        take_pending_reject(&mut ctx),
        Some(PendingRejectKind::Unauthorized)
    );

    let grace_only_eng: PayloadEncryptEngine =
        PayloadEncryptEngine::compile(PayloadEncryptConfig::new(grace)).unwrap();
    let (g_enc, g_nonce, g_body): (String, String, Vec<u8>) = grace_only_eng.encrypt_payload(
        &Method::Post,
        "/api/pay",
        Some("t1"),
        b"from-old-key",
        None,
    );
    let mut ctx_g: Context = Context::default();
    ctx_g
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/api/pay".to_owned())
        .set_body(g_body);
    set_req_hdr(ctx_g.get_mut_request(), HEADER_PAYLOAD_ENC, &g_enc);
    set_req_hdr(ctx_g.get_mut_request(), HEADER_PAYLOAD_NONCE, &g_nonce);
    set_req_hdr(ctx_g.get_mut_request(), "x-tenant", "t1");
    assert_eq!(
        engine.evaluate_request_sync(&mut ctx_g),
        Some(Status::Continue)
    );
    assert!(
        PayloadEncryptPlugin::summary(&ctx_g)
            .unwrap()
            .get_used_grace_key()
    );

    let mut ctx_bypass: Context = Context::default();
    ctx_bypass.get_mut_request().set_path("/healthz".to_owned());
    assert_eq!(
        engine.evaluate_request_sync(&mut ctx_bypass),
        Some(Status::Continue)
    );
    assert_eq!(
        PayloadEncryptPlugin::summary(&ctx_bypass)
            .unwrap()
            .get_decision(),
        PayloadEncryptDecision::BypassExemptRoute
    );
    assert_eq!(
        engine.apply_response_sync(&mut ctx_bypass),
        Status::Continue
    );

    let mut ctx_unprot: Context = Context::default();
    ctx_unprot.get_mut_request().set_path("/other".to_owned());
    assert_eq!(
        engine.evaluate_request_sync(&mut ctx_unprot),
        Some(Status::Continue)
    );
    assert_eq!(
        PayloadEncryptPlugin::summary(&ctx_unprot)
            .unwrap()
            .get_decision(),
        PayloadEncryptDecision::BypassUnprotectedRoute
    );

    let mut ctx_miss: Context = Context::default();
    ctx_miss.get_mut_request().set_path("/api/pay".to_owned());
    assert_eq!(engine.evaluate_request_sync(&mut ctx_miss), None);
    assert_eq!(
        take_pending_reject(&mut ctx_miss),
        Some(PendingRejectKind::BadRequest)
    );

    let mut ctx_half: Context = Context::default();
    ctx_half.get_mut_request().set_path("/api/pay".to_owned());
    set_req_hdr(ctx_half.get_mut_request(), HEADER_PAYLOAD_ENC, &enc_h);
    assert_eq!(engine.evaluate_request_sync(&mut ctx_half), None);
    assert_eq!(
        take_pending_reject(&mut ctx_half),
        Some(PendingRejectKind::BadRequest)
    );

    let mut ctx_bad_env: Context = Context::default();
    ctx_bad_env
        .get_mut_request()
        .set_path("/api/pay".to_owned());
    set_req_hdr(ctx_bad_env.get_mut_request(), HEADER_PAYLOAD_ENC, "garbage");
    set_req_hdr(
        ctx_bad_env.get_mut_request(),
        HEADER_PAYLOAD_NONCE,
        &nonce_h,
    );
    assert_eq!(engine.evaluate_request_sync(&mut ctx_bad_env), None);
    assert_eq!(
        take_pending_reject(&mut ctx_bad_env),
        Some(PendingRejectKind::BadRequest)
    );

    let mut ctx_bad_nonce: Context = Context::default();
    ctx_bad_nonce
        .get_mut_request()
        .set_path("/api/pay".to_owned());
    set_req_hdr(ctx_bad_nonce.get_mut_request(), HEADER_PAYLOAD_ENC, &enc_h);
    set_req_hdr(ctx_bad_nonce.get_mut_request(), HEADER_PAYLOAD_NONCE, "bad");
    assert_eq!(engine.evaluate_request_sync(&mut ctx_bad_nonce), None);
    assert_eq!(
        take_pending_reject(&mut ctx_bad_nonce),
        Some(PendingRejectKind::BadRequest)
    );

    let mut ctx_big: Context = Context::default();
    ctx_big
        .get_mut_request()
        .set_path("/api/pay".to_owned())
        .set_body(vec![0u8; 300]);
    set_req_hdr(ctx_big.get_mut_request(), HEADER_PAYLOAD_ENC, &enc_h);
    set_req_hdr(ctx_big.get_mut_request(), HEADER_PAYLOAD_NONCE, &nonce_h);
    assert_eq!(engine.evaluate_request_sync(&mut ctx_big), None);
    assert_eq!(
        take_pending_reject(&mut ctx_big),
        Some(PendingRejectKind::PayloadTooLarge)
    );

    let mut ctx_unk: Context = Context::default();
    ctx_unk
        .get_mut_request()
        .set_path("/api/pay".to_owned())
        .set_body(vec![0u8; 32]);
    set_req_hdr(
        ctx_unk.get_mut_request(),
        HEADER_PAYLOAD_ENC,
        "v1;kid=unknown;alg=chacha20poly1305",
    );
    set_req_hdr(ctx_unk.get_mut_request(), HEADER_PAYLOAD_NONCE, &nonce_h);
    assert_eq!(engine.evaluate_request_sync(&mut ctx_unk), None);
    assert_eq!(
        take_pending_reject(&mut ctx_unk),
        Some(PendingRejectKind::Unauthorized)
    );

    let mut ctx_trunc: Context = Context::default();
    ctx_trunc
        .get_mut_request()
        .set_path("/api/pay".to_owned())
        .set_body(vec![1u8; 5]);
    set_req_hdr(ctx_trunc.get_mut_request(), HEADER_PAYLOAD_ENC, &enc_h);
    set_req_hdr(ctx_trunc.get_mut_request(), HEADER_PAYLOAD_NONCE, &nonce_h);
    assert_eq!(engine.evaluate_request_sync(&mut ctx_trunc), None);
    assert_eq!(
        take_pending_reject(&mut ctx_trunc),
        Some(PendingRejectKind::UnprocessableEntity)
    );

    let mut ctx_bad_b64: Context = Context::default();
    ctx_bad_b64
        .get_mut_request()
        .set_path("/api/pay".to_owned())
        .set_body(b"!!!invalid!!!".to_vec());
    set_req_hdr(
        ctx_bad_b64.get_mut_request(),
        HEADER_PAYLOAD_ENC,
        "v1;kid=k2;alg=chacha20poly1305;mode=b64u",
    );
    set_req_hdr(
        ctx_bad_b64.get_mut_request(),
        HEADER_PAYLOAD_NONCE,
        &nonce_h,
    );
    assert_eq!(engine.evaluate_request_sync(&mut ctx_bad_b64), None);
    assert_eq!(
        take_pending_reject(&mut ctx_bad_b64),
        Some(PendingRejectKind::UnprocessableEntity)
    );

    let mut ctx_auth_fail: Context = Context::default();
    ctx_auth_fail
        .get_mut_request()
        .set_path("/api/pay".to_owned())
        .set_body(vec![9u8; 32]);
    set_req_hdr(ctx_auth_fail.get_mut_request(), HEADER_PAYLOAD_ENC, &enc_h);
    set_req_hdr(
        ctx_auth_fail.get_mut_request(),
        HEADER_PAYLOAD_NONCE,
        &nonce_h,
    );
    assert_eq!(engine.evaluate_request_sync(&mut ctx_auth_fail), None);
    assert_eq!(
        take_pending_reject(&mut ctx_auth_fail),
        Some(PendingRejectKind::Unauthorized)
    );

    let stats: PayloadEncryptStats = engine.stats();
    assert_eq!(stats.get_decrypted_active_key(), 1);
    assert_eq!(stats.get_decrypted_grace_key(), 1);
    assert_eq!(stats.get_encrypted_responses(), 1);
    assert_eq!(stats.get_bypassed(), 2);
    assert_eq!(stats.get_rejected_missing_envelope(), 1);
    assert_eq!(stats.get_rejected_malformed_envelope(), 3);
    assert_eq!(stats.get_rejected_unknown_key(), 1);
    assert_eq!(stats.get_rejected_auth_failed(), 1);
    assert_eq!(stats.get_rejected_replay_nonce(), 1);
    assert_eq!(stats.get_rejected_too_large(), 1);
    assert_eq!(stats.get_rejected_invalid_wire(), 2);
    assert!(stats.get_total_requests() >= 14);
    engine.reset_stats();
    assert_eq!(engine.stats().get_total_requests(), 0);
}

#[test]
fn test_disabled_opportunistic_response_only_monitor_and_slots() {
    let active: PayloadEncryptKey = PayloadEncryptKey::new("k-main", key_a());

    let disabled: PayloadEncryptEngine = PayloadEncryptEngine::compile(
        PayloadEncryptConfig::new(active.clone()).with_enabled(false),
    )
    .unwrap();
    let mut ctx_dis: Context = Context::default();
    assert_eq!(
        disabled.evaluate_request_sync(&mut ctx_dis),
        Some(Status::Continue)
    );
    assert_eq!(
        PayloadEncryptPlugin::summary(&ctx_dis)
            .unwrap()
            .get_decision(),
        PayloadEncryptDecision::BypassDisabled
    );
    assert_eq!(disabled.apply_response_sync(&mut ctx_dis), Status::Continue);

    let opp: PayloadEncryptEngine = PayloadEncryptEngine::compile(
        PayloadEncryptConfig::opportunistic_gateway(active.clone())
            .with_strip_request_envelope_headers(false),
    )
    .unwrap();
    let mut ctx_plain: Context = Context::default();
    ctx_plain.get_mut_request().set_path("/items".to_owned());
    assert_eq!(
        opp.evaluate_request_sync(&mut ctx_plain),
        Some(Status::Continue)
    );
    assert_eq!(
        PayloadEncryptPlugin::summary(&ctx_plain)
            .unwrap()
            .get_decision(),
        PayloadEncryptDecision::PassedPlaintext
    );
    assert_eq!(opp.apply_response_sync(&mut ctx_plain), Status::Continue);

    let (b64_enc, b64_nonce, b64_body): (String, String, Vec<u8>) =
        opp.encrypt_payload(&Method::Get, "/items", None, b"hello-b64", None);
    let dec_b64: Vec<u8> = opp
        .decrypt_payload(
            &b64_enc,
            &b64_nonce,
            &Method::Get,
            "/items",
            None,
            &b64_body,
        )
        .unwrap();
    assert_eq!(dec_b64.as_slice(), b"hello-b64");
    assert!(
        opp.decrypt_payload(&b64_enc, &b64_nonce, &Method::Get, "/items", None, b"!!!")
            .is_none()
    );
    let mut ctx_b64: Context = Context::default();
    ctx_b64
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/items".to_owned())
        .set_body(b64_body);
    set_req_hdr(ctx_b64.get_mut_request(), HEADER_PAYLOAD_ENC, &b64_enc);
    set_req_hdr(ctx_b64.get_mut_request(), HEADER_PAYLOAD_NONCE, &b64_nonce);
    assert_eq!(
        opp.evaluate_request_sync(&mut ctx_b64),
        Some(Status::Continue)
    );
    assert_eq!(ctx_b64.get_request().get_body().as_slice(), b"hello-b64");
    assert!(
        ctx_b64
            .get_request()
            .get_headers()
            .get(HEADER_PAYLOAD_ENC)
            .is_some()
    );
    ctx_b64.get_mut_response().set_body(b"reply-b64");
    assert_eq!(opp.apply_response_sync(&mut ctx_b64), Status::Continue);

    let resp_only: PayloadEncryptEngine =
        PayloadEncryptEngine::compile(PayloadEncryptConfig::response_seal_only(active.clone()))
            .unwrap();
    let mut ctx_ro: Context = Context::default();
    ctx_ro.get_mut_request().set_path("/data".to_owned());
    assert_eq!(
        resp_only.evaluate_request_sync(&mut ctx_ro),
        Some(Status::Continue)
    );
    ctx_ro.get_mut_response().set_body(b"sealed-out");
    assert_eq!(resp_only.apply_response_sync(&mut ctx_ro), Status::Continue);
    assert_eq!(
        PayloadEncryptPlugin::summary(&ctx_ro)
            .unwrap()
            .get_decision(),
        PayloadEncryptDecision::EncryptedResponse
    );
    let mut ctx_ro_direct: Context = Context::default();
    ctx_ro_direct
        .get_mut_request()
        .set_path("/healthz".to_owned());
    assert_eq!(
        resp_only.apply_response_sync(&mut ctx_ro_direct),
        Status::Continue
    );

    let resp_only_all: PayloadEncryptEngine = PayloadEncryptEngine::compile(
        PayloadEncryptConfig::new(active.clone())
            .with_mode(PayloadEncryptMode::EncryptResponseOnly),
    )
    .unwrap();
    let mut ctx_ro_all: Context = Context::default();
    ctx_ro_all.get_mut_request().set_path("/open".to_owned());
    ctx_ro_all.get_mut_response().set_body(b"abc");
    assert_eq!(
        resp_only_all.apply_response_sync(&mut ctx_ro_all),
        Status::Continue
    );

    let mon: PayloadEncryptEngine =
        PayloadEncryptEngine::compile(PayloadEncryptConfig::monitor_audit(active.clone())).unwrap();
    let mut ctx_mon: Context = Context::default();
    ctx_mon.get_mut_request().set_path("/orders".to_owned());
    assert_eq!(
        mon.evaluate_request_sync(&mut ctx_mon),
        Some(Status::Continue)
    );
    assert_eq!(
        PayloadEncryptPlugin::summary(&ctx_mon)
            .unwrap()
            .get_decision(),
        PayloadEncryptDecision::MonitoredViolation
    );
    assert_eq!(mon.apply_response_sync(&mut ctx_mon), Status::Continue);
    assert_eq!(mon.stats().get_monitor_only_violations(), 1);
    let mut ctx_mon_none: Context = Context::default();
    assert_eq!(mon.apply_response_sync(&mut ctx_mon_none), Status::Continue);

    let mut ctx_slots: Context = Context::default();
    assert!(get_summary_slot(&ctx_slots).is_none());
    assert!(take_pending_reject(&mut ctx_slots).is_none());
    let _: Option<ArcAnySendSync> = ctx_slots
        .get_mut_attributes()
        .insert("other_key".to_owned(), Arc::new(1u32));
    assert!(get_summary_slot(&ctx_slots).is_none());
    assert!(take_pending_reject(&mut ctx_slots).is_none());
    put_summary_slot(&mut ctx_slots, PayloadEncryptSummary::default());
    put_summary_slot(&mut ctx_slots, PayloadEncryptSummary::default());
    let shared_sum: ArcAnySendSync = ctx_slots
        .get_attributes()
        .get(ATTR_SUMMARY_MAP_KEY)
        .unwrap()
        .clone();
    put_summary_slot(&mut ctx_slots, PayloadEncryptSummary::default());
    update_summary_response_encrypted(&mut ctx_slots, "k1", PayloadWireMode::Binary, 20);
    let shared_sum2: ArcAnySendSync = ctx_slots
        .get_attributes()
        .get(ATTR_SUMMARY_MAP_KEY)
        .unwrap()
        .clone();
    update_summary_response_encrypted(&mut ctx_slots, "k1", PayloadWireMode::Binary, 24);
    drop(shared_sum);
    drop(shared_sum2);

    store_pending_reject(&mut ctx_slots, PendingRejectKind::BadRequest);
    store_pending_reject(&mut ctx_slots, PendingRejectKind::Unauthorized);
    let shared_rej: ArcAnySendSync = ctx_slots
        .get_attributes()
        .get(ATTR_PENDING_REJECT_MAP_KEY)
        .unwrap()
        .clone();
    store_pending_reject(&mut ctx_slots, PendingRejectKind::PayloadTooLarge);
    assert_eq!(
        take_pending_reject(&mut ctx_slots),
        Some(PendingRejectKind::PayloadTooLarge)
    );
    let shared_rej2: ArcAnySendSync = ctx_slots
        .get_attributes()
        .get(ATTR_PENDING_REJECT_MAP_KEY)
        .unwrap()
        .clone();
    assert!(take_pending_reject(&mut ctx_slots).is_none());
    drop(shared_rej);
    drop(shared_rej2);

    for i in 0usize..24 {
        let _: Option<ArcAnySendSync> = ctx_slots
            .get_mut_attributes()
            .insert(format!("pad_{i}"), Arc::new(i));
    }
    put_summary_slot(&mut ctx_slots, PayloadEncryptSummary::default());
    assert!(get_summary_slot(&ctx_slots).is_some());
    update_summary_response_encrypted(&mut ctx_slots, "k2", PayloadWireMode::Base64Url, 30);
    store_pending_reject(&mut ctx_slots, PendingRejectKind::UnprocessableEntity);
    assert_eq!(
        take_pending_reject(&mut ctx_slots),
        Some(PendingRejectKind::UnprocessableEntity)
    );

    let mut large_req_hdrs: RequestHeaders = RequestHeaders::default();
    for i in 0usize..24 {
        let mut dq: VecDeque<String> = VecDeque::new();
        dq.push_back(format!("v{i}"));
        let _: Option<VecDeque<String>> = large_req_hdrs.insert(format!("x-h-{i}"), dq);
    }
    let _: Option<VecDeque<String>> =
        large_req_hdrs.insert(CONTENT_LENGTH.to_owned(), VecDeque::new());
    update_request_content_length_if_present(&mut large_req_hdrs, 12);
    assert_eq!(
        large_req_hdrs
            .get(CONTENT_LENGTH)
            .unwrap()
            .front()
            .unwrap()
            .as_str(),
        "12"
    );
    let scanned: ScannedEncryptHeaders<'_> = scan_encrypt_headers(
        &large_req_hdrs,
        HEADER_PAYLOAD_ENC,
        HEADER_PAYLOAD_NONCE,
        Some("x-h-1"),
    );
    assert_eq!(scanned.2, Some("v1"));
    let mut small_req_hdrs: RequestHeaders = RequestHeaders::default();
    update_request_content_length_if_present(&mut small_req_hdrs, 5);
    let _: Option<VecDeque<String>> = small_req_hdrs.insert("x-a".to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> =
        small_req_hdrs.insert(CONTENT_LENGTH.to_owned(), VecDeque::new());
    update_request_content_length_if_present(&mut small_req_hdrs, 7);

    let mut resp_hdr_test: Response = Response::default();
    set_response_header_in_place(&mut resp_hdr_test, "x-k", "v1");
    set_response_header_in_place(&mut resp_hdr_test, "x-k", "v1");
    set_response_header_in_place(&mut resp_hdr_test, "x-k", "v2");
    resp_hdr_test
        .get_mut_headers()
        .get_mut("x-k")
        .unwrap()
        .clear();
    set_response_header_in_place(&mut resp_hdr_test, "x-k", "v3");
    for i in 0usize..24 {
        set_response_header_in_place(&mut resp_hdr_test, &format!("x-r-{i}"), "1");
    }
    set_response_header_in_place(&mut resp_hdr_test, "x-r-1", "2");

    let guard: ReplayNonceGuard = ReplayNonceGuard::new(60, 2);
    let n1: [u8; 12] = [1u8; 12];
    let n2: [u8; 12] = [2u8; 12];
    let n3: [u8; 12] = [3u8; 12];
    assert!(guard.check_and_record(1, &n1));
    assert!(!guard.check_and_record(1, &n1));
    assert!(guard.check_and_record(1, &n2));
    assert!(guard.check_and_record(1, &n3));

    for dec in [
        PayloadEncryptDecision::Decrypted,
        PayloadEncryptDecision::EncryptedResponse,
        PayloadEncryptDecision::PassedPlaintext,
        PayloadEncryptDecision::BypassDisabled,
        PayloadEncryptDecision::BypassExemptRoute,
        PayloadEncryptDecision::BypassUnprotectedRoute,
        PayloadEncryptDecision::RejectedMissingEnvelope,
        PayloadEncryptDecision::RejectedMalformedEnvelope,
        PayloadEncryptDecision::RejectedUnknownKey,
        PayloadEncryptDecision::RejectedAuthFailed,
        PayloadEncryptDecision::RejectedReplayNonce,
        PayloadEncryptDecision::RejectedTooLarge,
        PayloadEncryptDecision::RejectedInvalidWire,
        PayloadEncryptDecision::MonitoredViolation,
    ] {
        assert!(!dec.as_status_label().is_empty());
    }
}

#[tokio::test]
async fn test_global_hooks_and_wire_frames() {
    assert!(!PayloadEncryptPlugin::is_initialized());
    assert!(PayloadEncryptPlugin::get().is_none());
    assert!(PayloadEncryptPlugin::global_stats().is_none());
    PayloadEncryptPlugin::reset_global_stats();

    let (mut stream_pre, _c_pre): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_pre: Context = Context::default();
    assert_eq!(
        PayloadEncryptRequestHook::try_handle_sync(&mut stream_pre, &mut ctx_pre),
        Some(Status::Continue)
    );
    assert_eq!(
        PayloadEncryptRequestHook::new(&mut stream_pre, &mut ctx_pre)
            .await
            .handle(&mut stream_pre, &mut ctx_pre)
            .await,
        Status::Continue
    );
    assert_eq!(
        PayloadEncryptResponseHook::try_handle_sync(&mut stream_pre, &mut ctx_pre),
        Some(Status::Continue)
    );
    assert_eq!(
        PayloadEncryptResponseHook::new(&mut stream_pre, &mut ctx_pre)
            .await
            .handle(&mut stream_pre, &mut ctx_pre)
            .await,
        Status::Continue
    );

    let active: PayloadEncryptKey = PayloadEncryptKey::new("k-global", key_a());
    let engine: PayloadEncryptEngine =
        PayloadEncryptPlugin::init_preset(PayloadEncryptPreset::PciStrict, active.clone()).unwrap();
    assert!(PayloadEncryptPlugin::is_initialized());
    assert!(PayloadEncryptPlugin::get().is_some());
    assert_eq!(
        PayloadEncryptPlugin::init(PayloadEncryptConfig::new(active.clone())).err(),
        Some(PayloadEncryptError::AlreadyInitialized)
    );

    let (enc_h, nonce_h, ct_body): (String, String, Vec<u8>) = engine.encrypt_payload(
        &Method::Post,
        "/checkout",
        Some("acme"),
        b"{\"amount\":99}",
        Some([7u8; AEAD_NONCE_LEN]),
    );
    let (mut stream_ok, _c_ok): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_ok: Context = Context::default();
    ctx_ok
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/checkout".to_owned())
        .set_body(ct_body);
    set_req_hdr(ctx_ok.get_mut_request(), HEADER_PAYLOAD_ENC, &enc_h);
    set_req_hdr(ctx_ok.get_mut_request(), HEADER_PAYLOAD_NONCE, &nonce_h);
    set_req_hdr(ctx_ok.get_mut_request(), PRESET_TENANT_HEADER, "acme");
    assert_eq!(
        PayloadEncryptRequestHook::try_handle_sync(&mut stream_ok, &mut ctx_ok),
        Some(Status::Continue)
    );
    assert_eq!(
        ctx_ok.get_request().get_body().as_slice(),
        b"{\"amount\":99}"
    );
    ctx_ok.get_mut_response().set_body(b"{\"ok\":true}");
    assert_eq!(
        PayloadEncryptResponseHook::try_handle_sync(&mut stream_ok, &mut ctx_ok),
        Some(Status::Continue)
    );
    assert_eq!(
        PayloadEncryptResponseHook::new(&mut stream_ok, &mut ctx_ok)
            .await
            .handle(&mut stream_ok, &mut ctx_ok)
            .await,
        Status::Continue
    );

    let (mut s_400, mut c_400): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_400: Context = Context::default();
    ctx_400.get_mut_request().set_path("/checkout".to_owned());
    assert_eq!(
        PayloadEncryptRequestHook::try_handle_sync(&mut s_400, &mut ctx_400),
        None
    );
    assert_eq!(
        PayloadEncryptRequestHook::new(&mut s_400, &mut ctx_400)
            .await
            .handle(&mut s_400, &mut ctx_400)
            .await,
        Status::Reject
    );
    let wire_400: String = read_wire(&mut c_400).await;
    assert!(wire_400.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    assert!(wire_400.contains("x-payload-enc-status: rejected\r\n"));

    let (mut s_400_head, mut c_400_head): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_400_head: Context = Context::default();
    ctx_400_head
        .get_mut_request()
        .set_method(Method::Head)
        .set_path("/checkout".to_owned());
    assert_eq!(
        PayloadEncryptRequestHook::new(&mut s_400_head, &mut ctx_400_head)
            .await
            .handle(&mut s_400_head, &mut ctx_400_head)
            .await,
        Status::Reject
    );
    let wire_head: String = read_wire(&mut c_400_head).await;
    assert!(wire_head.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    assert!(wire_head.ends_with("\r\n\r\n"));

    let (mut s_direct_ok, _c_direct_ok): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_direct_ok: Context = Context::default();
    ctx_direct_ok
        .get_mut_request()
        .set_path("/healthz".to_owned());
    assert_eq!(
        PayloadEncryptRequestHook::new(&mut s_direct_ok, &mut ctx_direct_ok)
            .await
            .handle(&mut s_direct_ok, &mut ctx_direct_ok)
            .await,
        Status::Continue
    );

    for (kind, version, method, expected_code) in [
        (
            PendingRejectKind::Unauthorized,
            HttpVersion::Http1_0,
            Method::Post,
            "401",
        ),
        (
            PendingRejectKind::PayloadTooLarge,
            HttpVersion::Http1_1,
            Method::Post,
            "413",
        ),
        (
            PendingRejectKind::UnprocessableEntity,
            HttpVersion::Http1_1,
            Method::Post,
            "422",
        ),
        (
            PendingRejectKind::BadRequest,
            HttpVersion::Http2,
            Method::Post,
            "400",
        ),
        (
            PendingRejectKind::Unauthorized,
            HttpVersion::Http2,
            Method::Head,
            "401",
        ),
    ] {
        let (mut s_k, mut c_k): (Stream, TcpStream) = make_stream_pair().await;
        let mut ctx_k: Context = Context::default();
        ctx_k
            .get_mut_request()
            .set_version(version)
            .set_method(method)
            .set_path("/checkout".to_owned());
        let _: Result<(), ResponseError> =
            engine.emit_pending_reject(&mut s_k, &mut ctx_k, kind).await;
        let wire_k: String = read_wire(&mut c_k).await;
        assert!(wire_k.contains(expected_code));
    }

    assert!(
        PayloadEncryptPlugin::global_stats()
            .unwrap()
            .get_total_requests()
            > 0
    );
    PayloadEncryptPlugin::reset_global_stats();
    assert_eq!(
        PayloadEncryptPlugin::global_stats()
            .unwrap()
            .get_total_requests(),
        0
    );

    assert!(parse_envelope_header("v1;kid=;alg=chacha20poly1305").is_none());
    assert!(
        parse_envelope_header(&format!("v1;kid={};alg=chacha20poly1305", "k".repeat(65))).is_none()
    );
    assert!(parse_envelope_header("v1;kid=k1;alg=aes256gcm").is_none());
    assert!(parse_envelope_header("v1;kid=k1;alg=chacha20poly1305;mode=unknown").is_none());
    assert!(parse_envelope_header("v1;kid=k1;alg=chacha20poly1305;extra=1").is_none());
    assert!(parse_envelope_header("kid=k1;alg=chacha20poly1305").is_none());
    assert!(parse_envelope_header("v1;kid=k1").is_none());
    assert!(parse_envelope_header("v1;alg=chacha20poly1305").is_none());
    assert!(parse_envelope_header("v1;kid=k1;alg=chacha20poly1305;mode=bin;").is_some());
    assert!(normalize_header_name("   ").is_err());
    assert!(normalize_header_name("bad header").is_err());
    assert!(validate_header_value("   ").is_err());
    assert!(validate_header_value("ok\r\n").is_err());
    assert!(validate_kid("").is_err());
    assert!(validate_kid(&"a".repeat(65)).is_err());
    assert!(validate_kid("bad;kid").is_err());
    assert_eq!(validate_kid("k_1.0-a").unwrap().as_ref(), "k_1.0-a");
    assert!(normalize_route_rule("").is_err());
    assert!(normalize_route_rule("no-slash").is_err());
    assert!(normalize_route_rule("/bad\npath").is_err());
    assert!(normalize_route_rule("/bad path").is_err());
    assert_eq!(normalize_route_rule("/").unwrap().as_ref(), "/");
    assert_eq!(normalize_route_rule("///").unwrap().as_ref(), "/");
    assert_eq!(normalize_route_rule("/a/b/").unwrap().as_ref(), "/a/b");
    assert_eq!(normalize_request_path(""), "/");
    assert_eq!(normalize_request_path("/"), "/");
    assert_eq!(normalize_request_path("///"), "/");
    assert_eq!(normalize_request_path("/a/b/?x=1"), "/a/b");
    assert!(matches_segment_prefix("/anything", "/"));
    assert!(!matches_segment_prefix("/a", "/api"));
    assert!(!matches_segment_prefix("/api2", "/api"));
    assert!(!matches_segment_prefix("/xyz", "/api"));

    let mut many_paths: Vec<String> = vec!["/".to_owned(), "/".to_owned(), "/a".to_owned()];
    for i in 0..10usize {
        many_paths.push(format!("/p-{i:02}"));
    }
    let big_routes: CompiledRouteSet = compile_route_set(
        &many_paths,
        &["/".to_owned(), "/".to_owned(), "/z".to_owned()],
    )
    .unwrap();
    let empty_routes: CompiledRouteSet = compile_route_set(&[], &[]).unwrap();
    assert!(!matches_route_set(&empty_routes, "/any"));
    let root_only_routes: CompiledRouteSet = compile_route_set(&["/".to_owned()], &[]).unwrap();
    assert!(matches_route_set(&root_only_routes, "/"));
    assert!(!matches_route_set(&root_only_routes, "x"));
    assert!(matches_route_set(&big_routes, "/"));
    assert!(matches_route_set(&big_routes, "/p-03"));
    assert!(matches_route_set(&big_routes, "/anything"));
    let non_root_routes: CompiledRouteSet =
        compile_route_set(&many_paths[2..], &["/a".to_owned(), "/api".to_owned()]).unwrap();
    assert!(!matches_route_set(&non_root_routes, "/"));
    assert!(matches_route_set(&non_root_routes, "/a"));
    assert!(!matches_route_set(&non_root_routes, "/p-99"));
    assert!(!matches_route_set(&non_root_routes, "/b"));
    assert!(!matches_route_set(&non_root_routes, "/a2"));

    let small_routes: CompiledRouteSet = compile_route_set(
        &["/ab".to_owned(), "/abcd".to_owned()],
        &["/api".to_owned()],
    )
    .unwrap();
    assert!(matches_route_set(&small_routes, "/ab"));
    assert!(!matches_route_set(&small_routes, "/ac"));
    assert!(!matches_route_set(&small_routes, "/a"));

    let mut large_req_hdrs: RequestHeaders = RequestHeaders::default();
    for i in 0..20usize {
        large_req_hdrs.insert(format!("x-h-{i}"), VecDeque::from(["1".to_owned()]));
    }
    large_req_hdrs.insert(
        HEADER_PAYLOAD_ENC.to_owned(),
        VecDeque::from(["v1;kid=k1;alg=chacha20poly1305".to_owned()]),
    );
    large_req_hdrs.insert(
        HEADER_PAYLOAD_NONCE.to_owned(),
        VecDeque::from(["AAAAAAAAAAAAAAAA".to_owned()]),
    );
    large_req_hdrs.insert("x-tenant".to_owned(), VecDeque::from(["acme".to_owned()]));
    let (le, ln, lt): ScannedEncryptHeaders<'_> = scan_encrypt_headers(
        &large_req_hdrs,
        HEADER_PAYLOAD_ENC,
        HEADER_PAYLOAD_NONCE,
        Some("x-tenant"),
    );
    assert!(le.is_some() && ln.is_some() && lt == Some("acme"));
    let (_, _, lt_none): ScannedEncryptHeaders<'_> = scan_encrypt_headers(
        &large_req_hdrs,
        HEADER_PAYLOAD_ENC,
        HEADER_PAYLOAD_NONCE,
        None,
    );
    assert!(lt_none.is_none());

    let mut empty_cl_hdrs: RequestHeaders = RequestHeaders::default();
    update_request_content_length_if_present(&mut empty_cl_hdrs, 5);
    empty_cl_hdrs.insert(CONTENT_LENGTH.to_owned(), VecDeque::new());
    update_request_content_length_if_present(&mut empty_cl_hdrs, 12);
    assert_eq!(
        empty_cl_hdrs
            .get(CONTENT_LENGTH)
            .and_then(VecDeque::front)
            .map(String::as_str),
        Some("12")
    );
    let mut large_cl_hdrs: RequestHeaders = RequestHeaders::default();
    for i in 0..20usize {
        large_cl_hdrs.insert(format!("x-c-{i}"), VecDeque::from(["1".to_owned()]));
    }
    large_cl_hdrs.insert(CONTENT_LENGTH.to_owned(), VecDeque::from(["99".to_owned()]));
    update_request_content_length_if_present(&mut large_cl_hdrs, 42);
    assert_eq!(
        large_cl_hdrs
            .get(CONTENT_LENGTH)
            .and_then(VecDeque::front)
            .map(String::as_str),
        Some("42")
    );

    let mut resp_hdr_edge: Response = Response::default();
    resp_hdr_edge
        .get_mut_headers()
        .insert("x-e".to_owned(), VecDeque::new());
    set_response_header_in_place(&mut resp_hdr_edge, "x-e", "a");
    set_response_header_in_place(&mut resp_hdr_edge, "x-e", "a");
    set_response_header_in_place(&mut resp_hdr_edge, "x-e", "b");
    for i in 0..20usize {
        resp_hdr_edge.set_header(format!("x-lr-{i}"), "1");
    }
    set_response_header_in_place(&mut resp_hdr_edge, "x-e", "c");
    assert_eq!(
        resp_hdr_edge.try_get_header_back("x-e").as_deref(),
        Some("c")
    );

    let mut ctx_attr_edge: Context = Context::default();
    let _: Option<ArcAnySendSync> = ctx_attr_edge
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(1u8));
    put_summary_slot(&mut ctx_attr_edge, PayloadEncryptSummary::default());
    let _: Option<ArcAnySendSync> = ctx_attr_edge
        .get_mut_attributes()
        .insert(ATTR_PENDING_REJECT_MAP_KEY.to_owned(), Arc::new(1u8));
    assert!(take_pending_reject(&mut ctx_attr_edge).is_none());
    store_pending_reject(&mut ctx_attr_edge, PendingRejectKind::BadRequest);
    assert_eq!(
        take_pending_reject(&mut ctx_attr_edge),
        Some(PendingRejectKind::BadRequest)
    );
    let mut ctx_sum_empty: Context = Context::default();
    update_summary_response_encrypted(&mut ctx_sum_empty, "k1", PayloadWireMode::Binary, 16);
    assert_eq!(
        get_summary_slot(&ctx_sum_empty).unwrap().get_decision(),
        PayloadEncryptDecision::EncryptedResponse
    );
    let mut ctx_sum_dec: Context = Context::default();
    put_summary_slot(
        &mut ctx_sum_dec,
        PayloadEncryptSummary {
            decision: PayloadEncryptDecision::Decrypted,
            kid: Some("k1".to_owned()),
            wire_mode: PayloadWireMode::Binary,
            request_decrypted: true,
            used_grace_key: false,
            response_encrypted: false,
            blocked: false,
            monitored: false,
            bypassed: false,
            request_plaintext_bytes: 5,
            response_ciphertext_bytes: 0,
        },
    );
    let hold_dec: ArcAnySendSync = ctx_sum_dec
        .get_attributes()
        .get(ATTR_SUMMARY_MAP_KEY)
        .unwrap()
        .clone();
    update_summary_response_encrypted(&mut ctx_sum_dec, "k1", PayloadWireMode::Binary, 21);
    drop(hold_dec);
    assert_eq!(
        get_summary_slot(&ctx_sum_dec).unwrap().get_decision(),
        PayloadEncryptDecision::Decrypted
    );
    let mut ctx_sum_large: Context = Context::default();
    for i in 0..20usize {
        ctx_sum_large.set_attribute(format!("x-s-{i}"), i);
    }
    update_summary_response_encrypted(&mut ctx_sum_large, "k1", PayloadWireMode::Binary, 22);
    assert!(get_summary_slot(&ctx_sum_large).is_some());

    let guard_wrap: Arc<ReplayNonceGuard> = Arc::new(ReplayNonceGuard::new(60, 4));
    let mut same_shard_count: usize = 0;
    let mut nonce_counter: u32 = 0;
    while same_shard_count < 6 {
        let mut n: [u8; AEAD_NONCE_LEN] = [0u8; AEAD_NONCE_LEN];
        n[0..4].copy_from_slice(&nonce_counter.to_le_bytes());
        let (s_idx, _): (usize, u128) = pack_replay_fingerprint(1, &n);
        if s_idx == 0 {
            assert!(guard_wrap.check_and_record(1, &n));
            same_shard_count += 1;
        }
        nonce_counter += 1;
    }
    let guard_exp: ReplayNonceGuard = ReplayNonceGuard::new(0, 4);
    let exp_nonce: [u8; AEAD_NONCE_LEN] = [9u8; AEAD_NONCE_LEN];
    assert!(guard_exp.check_and_record(2, &exp_nonce));
    thread::sleep(Duration::from_millis(2));
    assert!(guard_exp.check_and_record(2, &exp_nonce));
    let guard_poison: Arc<ReplayNonceGuard> = Arc::new(ReplayNonceGuard::new(60, 4));
    let (p_shard, _): (usize, u128) = pack_replay_fingerprint(3, &exp_nonce);
    let gp_clone: Arc<ReplayNonceGuard> = Arc::clone(&guard_poison);
    let p_handle: thread::JoinHandle<()> = thread::spawn(move || {
        let _g: MutexGuard<'_, ReplayShardRing> = gp_clone.shards[p_shard].ring.lock().unwrap();
        panic!("poison replay shard");
    });
    assert!(p_handle.join().is_err());
    assert!(guard_poison.check_and_record(3, &exp_nonce));

    let no_hdr_eng: PayloadEncryptEngine = PayloadEncryptEngine::compile(
        PayloadEncryptConfig::new(active.clone())
            .with_emit_status_header(false)
            .with_encrypt_responses(false),
    )
    .unwrap();
    let (mut s_nh, mut c_nh): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_nh: Context = Context::default();
    ctx_nh
        .get_mut_request()
        .set_version(HttpVersion::Http2)
        .set_path("/p".to_owned());
    let _: Result<(), ResponseError> = no_hdr_eng
        .emit_pending_reject(&mut s_nh, &mut ctx_nh, PendingRejectKind::BadRequest)
        .await;
    let _: String = read_wire(&mut c_nh).await;
    let mut ctx_no_enc_resp: Context = Context::default();
    ctx_no_enc_resp.get_mut_request().set_path("/p".to_owned());
    assert_eq!(
        no_hdr_eng.apply_response_sync(&mut ctx_no_enc_resp),
        Status::Continue
    );
    let mut ctx_bypass_nh: Context = Context::default();
    put_summary_slot(
        &mut ctx_bypass_nh,
        PayloadEncryptSummary {
            decision: PayloadEncryptDecision::BypassExemptRoute,
            bypassed: true,
            ..PayloadEncryptSummary::default()
        },
    );
    assert_eq!(
        no_hdr_eng.apply_response_sync(&mut ctx_bypass_nh),
        Status::Continue
    );
    let dis_eng: PayloadEncryptEngine = PayloadEncryptEngine::compile(
        PayloadEncryptConfig::new(active.clone()).with_enabled(false),
    )
    .unwrap();
    let mut ctx_dis: Context = Context::default();
    assert_eq!(dis_eng.apply_response_sync(&mut ctx_dis), Status::Continue);

    let opp_no_resp: PayloadEncryptEngine = PayloadEncryptEngine::compile(
        PayloadEncryptConfig::new(active.clone())
            .with_mode(PayloadEncryptMode::Opportunistic)
            .with_encrypt_responses(false),
    )
    .unwrap();
    let mut ctx_opp_nr: Context = Context::default();
    assert_eq!(
        opp_no_resp.apply_response_sync(&mut ctx_opp_nr),
        Status::Continue
    );
    let opp_with_resp: PayloadEncryptEngine = PayloadEncryptEngine::compile(
        PayloadEncryptConfig::new(active.clone())
            .with_mode(PayloadEncryptMode::Opportunistic)
            .with_encrypt_responses(true),
    )
    .unwrap();
    let mut ctx_opp_plain: Context = Context::default();
    assert_eq!(
        opp_with_resp.apply_response_sync(&mut ctx_opp_plain),
        Status::Continue
    );

    let ro_prot: PayloadEncryptEngine = PayloadEncryptEngine::compile(
        PayloadEncryptConfig::new(active.clone())
            .with_mode(PayloadEncryptMode::EncryptResponseOnly)
            .with_protected_prefixes(["/api"]),
    )
    .unwrap();
    let mut ctx_ro_api: Context = Context::default();
    ctx_ro_api.get_mut_request().set_path("/api/v1".to_owned());
    ctx_ro_api.get_mut_response().set_body(b"hi");
    assert_eq!(
        ro_prot.apply_response_sync(&mut ctx_ro_api),
        Status::Continue
    );
    let mut ctx_ro_other: Context = Context::default();
    ctx_ro_other
        .get_mut_request()
        .set_path("/public".to_owned());
    assert_eq!(
        ro_prot.apply_response_sync(&mut ctx_ro_other),
        Status::Continue
    );

    let mut small_tenant_hdrs: RequestHeaders = RequestHeaders::default();
    small_tenant_hdrs.insert("x-other".to_owned(), VecDeque::from(["v".to_owned()]));
    let (_, _, st_miss): ScannedEncryptHeaders<'_> = scan_encrypt_headers(
        &small_tenant_hdrs,
        HEADER_PAYLOAD_ENC,
        HEADER_PAYLOAD_NONCE,
        Some("x-tenant"),
    );
    assert!(st_miss.is_none());
    let (_, _, st_none): ScannedEncryptHeaders<'_> = scan_encrypt_headers(
        &small_tenant_hdrs,
        HEADER_PAYLOAD_ENC,
        HEADER_PAYLOAD_NONCE,
        None,
    );
    assert!(st_none.is_none());

    let mut ctx_wrong_sum: Context = Context::default();
    let _: Option<ArcAnySendSync> = ctx_wrong_sum
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(7u8));
    update_summary_response_encrypted(&mut ctx_wrong_sum, "k1", PayloadWireMode::Binary, 19);
    assert_eq!(
        get_summary_slot(&ctx_wrong_sum).unwrap().get_decision(),
        PayloadEncryptDecision::EncryptedResponse
    );
    let mut ctx_empty_rej: Context = Context::default();
    store_pending_reject(&mut ctx_empty_rej, PendingRejectKind::BadRequest);
    assert_eq!(
        take_pending_reject(&mut ctx_empty_rej),
        Some(PendingRejectKind::BadRequest)
    );

    let mut ctx_sum_uniq_dec: Context = Context::default();
    put_summary_slot(
        &mut ctx_sum_uniq_dec,
        PayloadEncryptSummary {
            decision: PayloadEncryptDecision::Decrypted,
            kid: Some("k1".to_owned()),
            request_decrypted: true,
            ..PayloadEncryptSummary::default()
        },
    );
    update_summary_response_encrypted(&mut ctx_sum_uniq_dec, "k1", PayloadWireMode::Binary, 30);
    assert_eq!(
        get_summary_slot(&ctx_sum_uniq_dec).unwrap().get_decision(),
        PayloadEncryptDecision::Decrypted
    );
    let mut ctx_sum_shared_nokid: Context = Context::default();
    put_summary_slot(&mut ctx_sum_shared_nokid, PayloadEncryptSummary::default());
    let hold_nokid: ArcAnySendSync = ctx_sum_shared_nokid
        .get_attributes()
        .get(ATTR_SUMMARY_MAP_KEY)
        .unwrap()
        .clone();
    update_summary_response_encrypted(&mut ctx_sum_shared_nokid, "k2", PayloadWireMode::Binary, 18);
    drop(hold_nokid);
    assert_eq!(
        get_summary_slot(&ctx_sum_shared_nokid)
            .unwrap()
            .try_get_kid()
            .as_deref(),
        Some("k2")
    );
    let mut ctx_large_rej: Context = Context::default();
    for i in 0..20usize {
        ctx_large_rej.set_attribute(format!("x-rj-{i}"), i);
    }
    store_pending_reject(&mut ctx_large_rej, PendingRejectKind::Unauthorized);
    assert_eq!(
        take_pending_reject(&mut ctx_large_rej),
        Some(PendingRejectKind::Unauthorized)
    );

    let prot_only_eng: PayloadEncryptEngine = PayloadEncryptEngine::compile(
        PayloadEncryptConfig::new(active.clone())
            .with_protected_prefixes(["/secure"])
            .with_replay_guard_enabled(false),
    )
    .unwrap();
    let mut ctx_unprot: Context = Context::default();
    ctx_unprot.get_mut_request().set_path("/open".to_owned());
    assert_eq!(
        prot_only_eng.evaluate_request_sync(&mut ctx_unprot),
        Some(Status::Continue)
    );
    let mut ctx_nonce_only: Context = Context::default();
    ctx_nonce_only
        .get_mut_request()
        .set_path("/secure/a".to_owned());
    set_req_hdr(
        ctx_nonce_only.get_mut_request(),
        HEADER_PAYLOAD_NONCE,
        "AAAAAAAAAAAAAAAA",
    );
    assert_eq!(
        prot_only_eng.evaluate_request_sync(&mut ctx_nonce_only),
        None
    );
    assert_eq!(
        prot_only_eng.apply_response_sync(&mut ctx_nonce_only),
        Status::Continue
    );
    let (pe_enc, pe_nonce, pe_ct): (String, String, Vec<u8>) =
        prot_only_eng.encrypt_payload(&Method::Post, "/secure/b", None, b"ok", None);
    let mut ctx_no_replay: Context = Context::default();
    ctx_no_replay
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/secure/b".to_owned())
        .set_body(pe_ct.clone());
    set_req_hdr(ctx_no_replay.get_mut_request(), HEADER_PAYLOAD_ENC, &pe_enc);
    set_req_hdr(
        ctx_no_replay.get_mut_request(),
        HEADER_PAYLOAD_NONCE,
        &pe_nonce,
    );
    assert_eq!(
        prot_only_eng.evaluate_request_sync(&mut ctx_no_replay),
        Some(Status::Continue)
    );
    let mon_valid_eng: PayloadEncryptEngine = PayloadEncryptEngine::compile(
        PayloadEncryptConfig::new(active.clone())
            .with_mode(PayloadEncryptMode::MonitorOnly)
            .with_replay_guard_enabled(false),
    )
    .unwrap();
    let mut ctx_mon_ok: Context = Context::default();
    ctx_mon_ok
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/secure/b".to_owned())
        .set_body(pe_ct);
    set_req_hdr(ctx_mon_ok.get_mut_request(), HEADER_PAYLOAD_ENC, &pe_enc);
    set_req_hdr(
        ctx_mon_ok.get_mut_request(),
        HEADER_PAYLOAD_NONCE,
        &pe_nonce,
    );
    assert_eq!(
        mon_valid_eng.evaluate_request_sync(&mut ctx_mon_ok),
        Some(Status::Continue)
    );
}
