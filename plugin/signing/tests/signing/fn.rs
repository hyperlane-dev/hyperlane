use super::*;

fn to_hex_lower(bytes: &[u8]) -> String {
    let mut out: String = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

async fn make_tcp_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    (stream, client)
}

fn set_req_header(req: &mut Request, name: &str, val: &str) {
    let mut vals: VecDeque<String> = VecDeque::new();
    vals.push_back(val.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(name.to_owned(), vals);
}

fn build_signed_context(
    method: Method,
    input: &SigningInput<'_>,
    key_id: &str,
    secret: &[u8],
    prefix_sha256: bool,
) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    req.set_method(method);
    req.set_path(input.get_path().to_owned());
    req.set_version(HttpVersion::Http1_1);
    req.set_body(input.get_body().to_vec());
    for (k, v) in input.get_query() {
        req.get_mut_querys()
            .entry((*k).to_owned())
            .or_default()
            .push_back((*v).to_owned());
    }
    for (k, v) in input.get_signed_headers() {
        if !v.is_empty() {
            set_req_header(req, k, v);
        }
    }
    let sig: String = SigningPlugin::sign_request(secret, input);
    let sig_header: String = if prefix_sha256 {
        format!("sha256={sig}")
    } else {
        sig
    };
    set_req_header(req, DEFAULT_KEY_ID_HEADER, key_id);
    set_req_header(req, DEFAULT_TIMESTAMP_HEADER, input.get_timestamp());
    if !input.get_nonce().is_empty() {
        set_req_header(req, DEFAULT_NONCE_HEADER, input.get_nonce());
    }
    set_req_header(req, DEFAULT_SIGNATURE_HEADER, &sig_header);
    ctx
}

#[test]
fn fips_180_4_sha256_and_rfc_4231_hmac_vectors() {
    assert_eq!(
        to_hex_lower(&SigningPlugin::sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        to_hex_lower(&SigningPlugin::sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        to_hex_lower(&SigningPlugin::sha256(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    let long_input: Vec<u8> = vec![b'a'; 130];
    let mut streamed: Sha256State = Sha256State::new();
    streamed.update(&long_input[..10]);
    streamed.update(&long_input[10..70]);
    streamed.update(&long_input[70..]);
    assert_eq!(streamed.finalize(), SigningPlugin::sha256(&long_input));
    let key1: [u8; 20] = [0x0b; 20];
    assert_eq!(
        to_hex_lower(&SigningPlugin::hmac_sha256(&key1, b"Hi There")),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    assert_eq!(
        to_hex_lower(&SigningPlugin::hmac_sha256(
            b"Jefe",
            b"what do ya want for nothing?"
        )),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    let key3: [u8; 20] = [0xaa; 20];
    let data3: [u8; 50] = [0xdd; 50];
    assert_eq!(
        to_hex_lower(&SigningPlugin::hmac_sha256(&key3, &data3)),
        "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
    );
    let key4: [u8; 25] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
    ];
    let data4: [u8; 50] = [0xcd; 50];
    assert_eq!(
        to_hex_lower(&SigningPlugin::hmac_sha256(&key4, &data4)),
        "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
    );
    let key6: [u8; 131] = [0xaa; 131];
    assert_eq!(
        to_hex_lower(&SigningPlugin::hmac_sha256(
            &key6,
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        )),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );
    let data7: &[u8] = b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";
    assert_eq!(
        to_hex_lower(&SigningPlugin::hmac_sha256(&key6, data7)),
        "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
    );
}

#[test]
fn constant_time_eq_and_key_debug_redaction() {
    assert!(SigningPlugin::constant_time_eq(b"abcdef", b"abcdef"));
    assert!(!SigningPlugin::constant_time_eq(b"abcdef", b"abcdeg"));
    assert!(!SigningPlugin::constant_time_eq(b"abcdef", b"xbcdef"));
    assert!(!SigningPlugin::constant_time_eq(b"abc", b"abcd"));
    let key: SigningKey = SigningKey::new("kid-1", b"top-secret-key").with_expires_at(2_000_000);
    let debug_str: String = format!("{key:?}");
    assert!(debug_str.contains("kid-1"));
    assert!(debug_str.contains("<redacted>"));
    assert!(!debug_str.contains("top-secret-key"));
}

#[test]
fn config_validation_and_error_display() {
    assert_eq!(
        SigningPlugin::compile(SigningConfig::default()).err(),
        Some(SigningError::NoKeysConfigured)
    );
    assert_eq!(
        SigningPlugin::compile(SigningConfig::with_single_key(SigningKey::new(
            "  ", b"sec"
        )))
        .err(),
        Some(SigningError::EmptyKeyId)
    );
    assert_eq!(
        SigningPlugin::compile(SigningConfig::with_single_key(SigningKey::new("k1", b""))).err(),
        Some(SigningError::EmptyKeySecret)
    );
    assert_eq!(
        SigningPlugin::compile(
            SigningConfig::with_single_key(SigningKey::new("k1", b"a"))
                .with_key(SigningKey::new("k1", b"b"))
        )
        .err(),
        Some(SigningError::DuplicateKeyId)
    );
    assert_eq!(
        SigningPlugin::compile(
            SigningConfig::with_single_key(SigningKey::new("k1", b"a")).with_max_skew_secs(0)
        )
        .err(),
        Some(SigningError::InvalidMaxSkew)
    );
    assert_eq!(
        SigningPlugin::compile(
            SigningConfig::with_single_key(SigningKey::new("k1", b"a")).with_key_id_header(" ")
        )
        .err(),
        Some(SigningError::EmptyHeaderName)
    );
    assert_eq!(
        SigningPlugin::compile(
            SigningConfig::with_single_key(SigningKey::new("k1", b"a")).with_timestamp_header("")
        )
        .err(),
        Some(SigningError::EmptyHeaderName)
    );
    assert_eq!(
        SigningPlugin::compile(
            SigningConfig::with_single_key(SigningKey::new("k1", b"a")).with_nonce_header("")
        )
        .err(),
        Some(SigningError::EmptyHeaderName)
    );
    assert_eq!(
        SigningPlugin::compile(
            SigningConfig::with_single_key(SigningKey::new("k1", b"a")).with_signature_header("")
        )
        .err(),
        Some(SigningError::EmptyHeaderName)
    );
    assert_eq!(
        SigningPlugin::compile(
            SigningConfig::with_single_key(SigningKey::new("k1", b"a")).with_signed_header(" ")
        )
        .err(),
        Some(SigningError::EmptyHeaderName)
    );
    assert_eq!(
        SigningPlugin::compile(
            SigningConfig::with_single_key(SigningKey::new("k1", b"a")).with_include_prefix(" ")
        )
        .err(),
        Some(SigningError::EmptyPathPrefix)
    );
    assert_eq!(
        SigningPlugin::compile(
            SigningConfig::with_single_key(SigningKey::new("k1", b"a")).with_exempt_prefix("")
        )
        .err(),
        Some(SigningError::EmptyPathPrefix)
    );
    let errors: [SigningError; 7] = [
        SigningError::EmptyKeyId,
        SigningError::EmptyKeySecret,
        SigningError::DuplicateKeyId,
        SigningError::NoKeysConfigured,
        SigningError::InvalidMaxSkew,
        SigningError::EmptyHeaderName,
        SigningError::EmptyPathPrefix,
    ];
    for err in errors {
        let msg: String = err.to_string();
        assert!(!msg.is_empty());
    }
    assert_eq!(normalize_prefix("/"), "/");
    assert_eq!(normalize_prefix("///"), "/");
    assert_eq!(normalize_prefix("/api/v1/"), "/api/v1");
    assert!(path_matches_prefix("/anything", "/"));
    assert!(path_matches_prefix("/api/v1", "/api/v1"));
    assert!(path_matches_prefix("/api/v1/items", "/api/v1"));
    assert!(!path_matches_prefix("/api/v10", "/api/v1"));
    assert!(!path_matches_prefix("/other", "/api/v1"));
}

#[test]
fn key_rotation_expiration_skew_replay_and_canonical_signing() {
    let now: u64 = 1_700_000_000;
    let config: SigningConfig = SigningConfig::with_single_key(SigningKey::new("k2", b"secret-2"))
        .with_key(SigningKey::new("k1", b"secret-1").with_expires_at(now + 100))
        .with_key(SigningKey::new("k-old", b"secret-old").with_expires_at(now))
        .with_signed_header("Content-Type")
        .with_signed_header("X-Optional")
        .with_include_prefix("/api")
        .with_exempt_prefix("/api/health")
        .with_method_mask(
            SIGNING_METHOD_GET
                | SIGNING_METHOD_POST
                | SIGNING_METHOD_PUT
                | SIGNING_METHOD_DELETE
                | SIGNING_METHOD_PATCH
                | SIGNING_METHOD_HEAD
                | SIGNING_METHOD_OPTIONS
                | SIGNING_METHOD_CONNECT
                | SIGNING_METHOD_TRACE,
        )
        .with_max_skew_secs(60)
        .with_max_nonces(64);
    let engine: SigningEngine = SigningPlugin::compile(config).unwrap();
    let ts_str: String = now.to_string();
    let mut ctx_ok: Context = build_signed_context(
        Method::Post,
        &SigningInput::new("POST", "/api/orders", &ts_str, "nonce-1")
            .with_query(&[("z", "2"), ("a", "1")])
            .with_signed_headers(&[("content-type", "application/json"), ("x-optional", "")])
            .with_body(b"{\"item\":\"book\"}"),
        "k2",
        b"secret-2",
        true,
    );
    assert_eq!(
        engine.evaluate_at(&mut ctx_ok, now),
        SigningOutcome::Verified
    );
    let ident: SigningIdentity = SigningPlugin::get_identity(&ctx_ok).unwrap();
    assert_eq!(ident.get_key_id(), "k2");
    assert_eq!(ident.get_timestamp(), now);
    assert_eq!(ident.get_nonce(), "nonce-1");
    assert_eq!(
        SigningPlugin::get_outcome(&ctx_ok),
        Some(SigningOutcome::Verified)
    );
    let mut ctx_replay: Context = build_signed_context(
        Method::Post,
        &SigningInput::new("POST", "/api/orders", &ts_str, "nonce-1")
            .with_query(&[("z", "2"), ("a", "1")])
            .with_signed_headers(&[("content-type", "application/json"), ("x-optional", "")])
            .with_body(b"{\"item\":\"book\"}"),
        "k2",
        b"secret-2",
        false,
    );
    assert_eq!(
        engine.evaluate_at(&mut ctx_replay, now),
        SigningOutcome::RejectedReplay
    );
    let mut ctx_rotated: Context = build_signed_context(
        Method::Get,
        &SigningInput::new("GET", "/api/orders", &ts_str, "nonce-k1")
            .with_signed_headers(&[("content-type", "text/plain"), ("x-optional", "")]),
        "k1",
        b"secret-1",
        false,
    );
    assert_eq!(
        engine.evaluate_at(&mut ctx_rotated, now),
        SigningOutcome::Verified
    );
    let mut ctx_exp_key: Context = build_signed_context(
        Method::Get,
        &SigningInput::new("GET", "/api/orders", &ts_str, "nonce-old"),
        "k-old",
        b"secret-old",
        false,
    );
    assert_eq!(
        engine.evaluate_at(&mut ctx_exp_key, now),
        SigningOutcome::RejectedExpired
    );
    let old_ts: String = (now - 61).to_string();
    let mut ctx_skew: Context = build_signed_context(
        Method::Get,
        &SigningInput::new("GET", "/api/orders", &old_ts, "nonce-skew"),
        "k2",
        b"secret-2",
        false,
    );
    assert_eq!(
        engine.evaluate_at(&mut ctx_skew, now),
        SigningOutcome::RejectedExpired
    );
    let mut ctx_unknown: Context = build_signed_context(
        Method::Get,
        &SigningInput::new("GET", "/api/orders", &ts_str, "nonce-unk"),
        "k-missing",
        b"secret-2",
        false,
    );
    assert_eq!(
        engine.evaluate_at(&mut ctx_unknown, now),
        SigningOutcome::RejectedUnknownKey
    );
    let mut ctx_bad_sig: Context = build_signed_context(
        Method::Get,
        &SigningInput::new("GET", "/api/orders", &ts_str, "nonce-bad"),
        "k2",
        b"wrong-secret",
        false,
    );
    assert_eq!(
        engine.evaluate_at(&mut ctx_bad_sig, now),
        SigningOutcome::RejectedSignature
    );
    let mut ctx_exempt: Context = Context::default();
    ctx_exempt.get_mut_request().set_method(Method::Get);
    ctx_exempt
        .get_mut_request()
        .set_path("/api/health".to_owned());
    assert_eq!(
        engine.evaluate_at(&mut ctx_exempt, now),
        SigningOutcome::Bypassed
    );
    let mut ctx_outside: Context = Context::default();
    ctx_outside.get_mut_request().set_method(Method::Get);
    ctx_outside.get_mut_request().set_path("/public".to_owned());
    assert_eq!(
        engine.evaluate_at(&mut ctx_outside, now),
        SigningOutcome::Bypassed
    );
    let mut ctx_empty_hdrs: Context = Context::default();
    ctx_empty_hdrs.get_mut_request().set_method(Method::Get);
    ctx_empty_hdrs
        .get_mut_request()
        .set_path("/api/orders".to_owned());
    assert_eq!(
        engine.evaluate_at(&mut ctx_empty_hdrs, now),
        SigningOutcome::RejectedMissing
    );
    let mut ctx_no_ts: Context = Context::default();
    ctx_no_ts.get_mut_request().set_method(Method::Get);
    ctx_no_ts
        .get_mut_request()
        .set_path("/api/orders".to_owned());
    set_req_header(ctx_no_ts.get_mut_request(), DEFAULT_KEY_ID_HEADER, "k2");
    assert_eq!(
        engine.evaluate_at(&mut ctx_no_ts, now),
        SigningOutcome::RejectedMissing
    );
    let mut ctx_bad_ts: Context = Context::default();
    ctx_bad_ts.get_mut_request().set_method(Method::Get);
    ctx_bad_ts
        .get_mut_request()
        .set_path("/api/orders".to_owned());
    set_req_header(ctx_bad_ts.get_mut_request(), DEFAULT_KEY_ID_HEADER, "k2");
    set_req_header(
        ctx_bad_ts.get_mut_request(),
        DEFAULT_TIMESTAMP_HEADER,
        "not-a-number",
    );
    assert_eq!(
        engine.evaluate_at(&mut ctx_bad_ts, now),
        SigningOutcome::RejectedMissing
    );
    let mut ctx_no_nonce: Context = Context::default();
    ctx_no_nonce.get_mut_request().set_method(Method::Get);
    ctx_no_nonce
        .get_mut_request()
        .set_path("/api/orders".to_owned());
    set_req_header(ctx_no_nonce.get_mut_request(), DEFAULT_KEY_ID_HEADER, "k2");
    set_req_header(
        ctx_no_nonce.get_mut_request(),
        DEFAULT_TIMESTAMP_HEADER,
        &ts_str,
    );
    assert_eq!(
        engine.evaluate_at(&mut ctx_no_nonce, now),
        SigningOutcome::RejectedMissing
    );
    let mut ctx_no_sig: Context = Context::default();
    ctx_no_sig.get_mut_request().set_method(Method::Get);
    ctx_no_sig
        .get_mut_request()
        .set_path("/api/orders".to_owned());
    set_req_header(ctx_no_sig.get_mut_request(), DEFAULT_KEY_ID_HEADER, "k2");
    set_req_header(
        ctx_no_sig.get_mut_request(),
        DEFAULT_TIMESTAMP_HEADER,
        &ts_str,
    );
    set_req_header(ctx_no_sig.get_mut_request(), DEFAULT_NONCE_HEADER, "n1");
    assert_eq!(
        engine.evaluate_at(&mut ctx_no_sig, now),
        SigningOutcome::RejectedMissing
    );
    let mut ctx_short_sig: Context = Context::default();
    ctx_short_sig.get_mut_request().set_method(Method::Get);
    ctx_short_sig
        .get_mut_request()
        .set_path("/api/orders".to_owned());
    set_req_header(ctx_short_sig.get_mut_request(), DEFAULT_KEY_ID_HEADER, "k2");
    set_req_header(
        ctx_short_sig.get_mut_request(),
        DEFAULT_TIMESTAMP_HEADER,
        &ts_str,
    );
    set_req_header(ctx_short_sig.get_mut_request(), DEFAULT_NONCE_HEADER, "n1");
    set_req_header(
        ctx_short_sig.get_mut_request(),
        DEFAULT_SIGNATURE_HEADER,
        "deadbeef",
    );
    assert_eq!(
        engine.evaluate_at(&mut ctx_short_sig, now),
        SigningOutcome::RejectedMissing
    );
    let mut ctx_non_hex_sig: Context = Context::default();
    ctx_non_hex_sig.get_mut_request().set_method(Method::Get);
    ctx_non_hex_sig
        .get_mut_request()
        .set_path("/api/orders".to_owned());
    set_req_header(
        ctx_non_hex_sig.get_mut_request(),
        DEFAULT_KEY_ID_HEADER,
        "k2",
    );
    set_req_header(
        ctx_non_hex_sig.get_mut_request(),
        DEFAULT_TIMESTAMP_HEADER,
        &ts_str,
    );
    set_req_header(
        ctx_non_hex_sig.get_mut_request(),
        DEFAULT_NONCE_HEADER,
        "n1",
    );
    let non_hex: String = "z".repeat(64);
    set_req_header(
        ctx_non_hex_sig.get_mut_request(),
        DEFAULT_SIGNATURE_HEADER,
        &non_hex,
    );
    assert_eq!(
        engine.evaluate_at(&mut ctx_non_hex_sig, now),
        SigningOutcome::RejectedMissing
    );
    let mut ctx_empty_kid: Context = build_signed_context(
        Method::Get,
        &SigningInput::new("GET", "/api/orders", &ts_str, "n-empty-kid"),
        "   ",
        b"secret-2",
        false,
    );
    assert_eq!(
        engine.evaluate_at(&mut ctx_empty_kid, now),
        SigningOutcome::RejectedMissing
    );
    assert_eq!(
        engine.evaluate_at(&mut ctx_replay, now + 200),
        SigningOutcome::RejectedExpired
    );
    let snap: SigningMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_verified(), 2);
    assert_eq!(snap.get_bypassed(), 2);
    assert_eq!(snap.get_rejected_unknown_key(), 1);
    assert_eq!(snap.get_rejected_signature(), 1);
    assert_eq!(snap.get_rejected_replay(), 1);
    assert_eq!(snap.get_rejected_expired(), 3);
    assert_eq!(snap.get_rejected_missing(), 8);
}

#[test]
fn method_mask_no_nonce_mode_and_shard_eviction() {
    assert_eq!(method_to_mask(&Method::Get), SIGNING_METHOD_GET);
    assert_eq!(method_to_mask(&Method::Post), SIGNING_METHOD_POST);
    assert_eq!(method_to_mask(&Method::Put), SIGNING_METHOD_PUT);
    assert_eq!(method_to_mask(&Method::Delete), SIGNING_METHOD_DELETE);
    assert_eq!(method_to_mask(&Method::Patch), SIGNING_METHOD_PATCH);
    assert_eq!(method_to_mask(&Method::Head), SIGNING_METHOD_HEAD);
    assert_eq!(method_to_mask(&Method::Options), SIGNING_METHOD_OPTIONS);
    assert_eq!(method_to_mask(&Method::Connect), SIGNING_METHOD_CONNECT);
    assert_eq!(method_to_mask(&Method::Trace), SIGNING_METHOD_TRACE);
    assert_eq!(
        method_to_mask(&Method::Unknown("CUSTOM".to_owned())),
        SIGNING_METHOD_ANY
    );
    let cfg_post_only: SigningConfig =
        SigningConfig::with_single_key(SigningKey::new("k1", b"sec"))
            .with_method_mask(SIGNING_METHOD_POST)
            .with_require_nonce(false)
            .with_mode(SigningMode::Monitor)
            .with_max_nonces(64)
            .with_max_skew_secs(10);
    let engine: SigningEngine = SigningPlugin::compile(cfg_post_only).unwrap();
    let mut ctx_get: Context = Context::default();
    ctx_get.get_mut_request().set_method(Method::Get);
    ctx_get.get_mut_request().set_path("/any".to_owned());
    assert_eq!(engine.evaluate(&mut ctx_get), SigningOutcome::Bypassed);
    let now: u64 = SigningPlugin::current_unix_secs();
    let ts: String = now.to_string();
    let mut ctx_no_nonce_ok: Context = build_signed_context(
        Method::Post,
        &SigningInput::new("POST", "/any", &ts, "").with_body(b"payload"),
        "k1",
        b"sec",
        false,
    );
    assert_eq!(
        engine.evaluate_at(&mut ctx_no_nonce_ok, now),
        SigningOutcome::Verified
    );
    let mut ctx_monitor_bad: Context = Context::default();
    ctx_monitor_bad.get_mut_request().set_method(Method::Post);
    ctx_monitor_bad
        .get_mut_request()
        .set_path("/any".to_owned());
    assert!(engine.try_enforce_sync(&mut ctx_monitor_bad));
    assert_eq!(
        SigningPlugin::get_outcome(&ctx_monitor_bad),
        Some(SigningOutcome::RejectedMissing)
    );
    let shard_target: usize = 0;
    let mut nonces: Vec<String> = Vec::new();
    let mut candidate: u64 = 0;
    while nonces.len() < 20 {
        let name: String = format!("evict-{candidate}");
        candidate += 1;
        if (nonce_fingerprint("k1", &name) as usize) & NONCE_SHARD_MASK == shard_target {
            nonces.push(name);
        }
    }
    let ts_early: String = (1_000u64).to_string();
    for (idx, nonce) in nonces.iter().enumerate() {
        let eval_now: u64 = if idx < 18 { 1_000 } else { 1_000 + 25 };
        let ts_use: String = if idx < 18 {
            ts_early.clone()
        } else {
            eval_now.to_string()
        };
        let mut ctx_fill: Context = build_signed_context(
            Method::Post,
            &SigningInput::new("POST", "/any", &ts_use, nonce),
            "k1",
            b"sec",
            false,
        );
        assert_eq!(
            engine.evaluate_at(&mut ctx_fill, eval_now),
            SigningOutcome::Verified
        );
    }
    let ts_reused: String = (1_000u64 + 30).to_string();
    let mut ctx_reused_after_expiry: Context = build_signed_context(
        Method::Post,
        &SigningInput::new("POST", "/any", &ts_reused, &nonces[18]),
        "k1",
        b"sec",
        false,
    );
    assert_eq!(
        engine.evaluate_at(&mut ctx_reused_after_expiry, 1_000 + 30),
        SigningOutcome::RejectedReplay
    );
    let ts_expired_slot: String = (1_000u64 + 60).to_string();
    let mut ctx_reused_expired_slot: Context = build_signed_context(
        Method::Post,
        &SigningInput::new("POST", "/any", &ts_expired_slot, &nonces[18]),
        "k1",
        b"sec",
        false,
    );
    assert_eq!(
        engine.evaluate_at(&mut ctx_reused_expired_slot, 1_000 + 60),
        SigningOutcome::Verified
    );
}

#[tokio::test]
async fn wire_401_h1_h2_head_and_global_hook_lifecycle() {
    let (mut stream_uninit, _client_uninit): (Stream, TcpStream) = make_tcp_stream_pair().await;
    let mut ctx_uninit: Context = Context::default();
    if !SigningPlugin::is_initialized() {
        assert_eq!(
            SigningRequestHook::try_handle_sync(&mut stream_uninit, &mut ctx_uninit),
            Some(Status::Continue)
        );
        let hook_uninit: SigningRequestHook =
            SigningRequestHook::new(&mut stream_uninit, &mut ctx_uninit).await;
        assert_eq!(
            hook_uninit
                .handle(&mut stream_uninit, &mut ctx_uninit)
                .await,
            Status::Continue
        );
        assert!(SigningPlugin::metrics().is_none());
    }
    let engine: SigningEngine = SigningPlugin::compile(SigningConfig::with_single_key(
        SigningKey::new("k1", b"wire-sec"),
    ))
    .unwrap();
    let outcomes: [SigningOutcome; 5] = [
        SigningOutcome::RejectedMissing,
        SigningOutcome::RejectedUnknownKey,
        SigningOutcome::RejectedExpired,
        SigningOutcome::RejectedReplay,
        SigningOutcome::RejectedSignature,
    ];
    for outcome in outcomes {
        let (mut stream, mut client): (Stream, TcpStream) = make_tcp_stream_pair().await;
        let mut ctx: Context = Context::default();
        ctx.get_mut_request().set_version(HttpVersion::Http1_1);
        ctx.get_mut_request().set_method(Method::Post);
        engine.send_rejection(&mut stream, &mut ctx, outcome).await;
        drop(stream);
        let mut buf: Vec<u8> = Vec::new();
        let _: io::Result<usize> = client.read_to_end(&mut buf).await;
        let text: String = String::from_utf8_lossy(&buf).into_owned();
        assert!(text.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "{text}");
        assert!(text.contains("www-authenticate:Signature\r\n"), "{text}");
    }
    let (mut stream_head, mut client_head): (Stream, TcpStream) = make_tcp_stream_pair().await;
    let mut ctx_head: Context = Context::default();
    ctx_head.get_mut_request().set_version(HttpVersion::Http1_1);
    ctx_head.get_mut_request().set_method(Method::Head);
    engine
        .send_rejection(
            &mut stream_head,
            &mut ctx_head,
            SigningOutcome::RejectedSignature,
        )
        .await;
    drop(stream_head);
    let mut head_buf: Vec<u8> = Vec::new();
    let _: io::Result<usize> = client_head.read_to_end(&mut head_buf).await;
    let head_text: String = String::from_utf8_lossy(&head_buf).into_owned();
    assert!(
        head_text.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
        "{head_text}"
    );
    let (mut stream_h2, mut client_h2): (Stream, TcpStream) = make_tcp_stream_pair().await;
    let mut ctx_h2: Context = Context::default();
    ctx_h2.get_mut_request().set_version(HttpVersion::Http2);
    ctx_h2.get_mut_request().set_method(Method::Get);
    engine
        .send_rejection(&mut stream_h2, &mut ctx_h2, SigningOutcome::RejectedReplay)
        .await;
    drop(stream_h2);
    let mut h2_buf: Vec<u8> = Vec::new();
    let _: io::Result<usize> = client_h2.read_to_end(&mut h2_buf).await;
    assert_eq!(ctx_h2.get_response().get_status_code(), 401);
    SigningPlugin::init(SigningConfig::with_single_key(SigningKey::new(
        "global-k1",
        b"global-secret",
    )))
    .unwrap();
    assert!(SigningPlugin::is_initialized());
    assert!(SigningPlugin::metrics().is_some());
    let now_str: String = SigningPlugin::current_unix_secs().to_string();
    let (mut s_ok, _c_ok): (Stream, TcpStream) = make_tcp_stream_pair().await;
    let mut ctx_ok: Context = build_signed_context(
        Method::Get,
        &SigningInput::new("GET", "/global/ok", &now_str, "global-n1"),
        "global-k1",
        b"global-secret",
        false,
    );
    assert_eq!(
        SigningRequestHook::try_handle_sync(&mut s_ok, &mut ctx_ok),
        Some(Status::Continue)
    );
    let mut ctx_ok_async: Context = build_signed_context(
        Method::Get,
        &SigningInput::new("GET", "/global/ok2", &now_str, "global-n2"),
        "global-k1",
        b"global-secret",
        false,
    );
    let hook_ok: SigningRequestHook = SigningRequestHook::new(&mut s_ok, &mut ctx_ok_async).await;
    assert_eq!(
        hook_ok.handle(&mut s_ok, &mut ctx_ok_async).await,
        Status::Continue
    );
    let (mut s_rej, mut c_rej): (Stream, TcpStream) = make_tcp_stream_pair().await;
    let mut ctx_rej: Context = Context::default();
    ctx_rej.get_mut_request().set_version(HttpVersion::Http1_1);
    ctx_rej.get_mut_request().set_method(Method::Post);
    ctx_rej.get_mut_request().set_path("/global/rej".to_owned());
    assert_eq!(
        SigningRequestHook::try_handle_sync(&mut s_rej, &mut ctx_rej),
        None
    );
    let hook_rej: SigningRequestHook = SigningRequestHook::new(&mut s_rej, &mut ctx_rej).await;
    assert_eq!(
        hook_rej.handle(&mut s_rej, &mut ctx_rej).await,
        Status::Reject
    );
    drop(s_rej);
    let mut rej_buf: Vec<u8> = Vec::new();
    let _: io::Result<usize> = c_rej.read_to_end(&mut rej_buf).await;
    assert!(String::from_utf8_lossy(&rej_buf).starts_with("HTTP/1.1 401 Unauthorized\r\n"));
    let (mut s_direct, mut c_direct): (Stream, TcpStream) = make_tcp_stream_pair().await;
    let mut ctx_direct: Context = Context::default();
    ctx_direct
        .get_mut_request()
        .set_version(HttpVersion::Http1_1);
    ctx_direct.get_mut_request().set_method(Method::Post);
    ctx_direct
        .get_mut_request()
        .set_path("/global/direct-rej".to_owned());
    let hook_direct: SigningRequestHook =
        SigningRequestHook::new(&mut s_direct, &mut ctx_direct).await;
    assert_eq!(
        hook_direct.handle(&mut s_direct, &mut ctx_direct).await,
        Status::Reject
    );
    drop(s_direct);
    let mut direct_buf: Vec<u8> = Vec::new();
    let _: io::Result<usize> = c_direct.read_to_end(&mut direct_buf).await;
    assert!(String::from_utf8_lossy(&direct_buf).starts_with("HTTP/1.1 401 Unauthorized\r\n"));
}

#[test]
fn concurrent_multithreaded_verification_and_replay_isolation() {
    let engine: Arc<SigningEngine> = Arc::new(
        SigningPlugin::compile(SigningConfig::with_single_key(SigningKey::new(
            "mt-k1",
            b"mt-secret",
        )))
        .unwrap(),
    );
    let now: u64 = 1_750_000_000;
    let ts: String = now.to_string();
    scope(|s: &Scope<'_, '_>| {
        let mut handles: Vec<ScopedJoinHandle<'_, ()>> = Vec::new();
        for tid in 0..4usize {
            let eng: Arc<SigningEngine> = Arc::clone(&engine);
            let ts_clone: String = ts.clone();
            handles.push(s.spawn(move || {
                for iter in 0..50usize {
                    let nonce: String = format!("t{tid}-n{iter}");
                    let mt_input: SigningInput<'_> =
                        SigningInput::new("POST", "/mt/pay", &ts_clone, &nonce).with_body(b"ok");
                    let mut ctx: Context =
                        build_signed_context(Method::Post, &mt_input, "mt-k1", b"mt-secret", false);
                    assert_eq!(eng.evaluate_at(&mut ctx, now), SigningOutcome::Verified);
                    let mut ctx_dup: Context =
                        build_signed_context(Method::Post, &mt_input, "mt-k1", b"mt-secret", false);
                    assert_eq!(
                        eng.evaluate_at(&mut ctx_dup, now),
                        SigningOutcome::RejectedReplay
                    );
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
    });
    let snap: SigningMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_verified(), 200);
    assert_eq!(snap.get_rejected_replay(), 200);
}

#[test]
fn simd_hex_sha256_dispatch_method_bytes_and_single_query_paths() {
    let block: [u8; 64] = [0x61; 64];
    let mut sw_state: [u32; 8] = SHA256_INIT;
    sha256_compress_sw(&mut sw_state, &block);
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        let mut sw_dispatch: [u32; 8] = SHA256_INIT;
        sha256_compress_dispatch(&mut sw_dispatch, &block, false);
        assert_eq!(sw_dispatch, sw_state);
        if has_aarch64_sha2() {
            let mut hw_dispatch: [u32; 8] = SHA256_INIT;
            sha256_compress_dispatch(&mut hw_dispatch, &block, true);
            assert_eq!(hw_dispatch, sw_state);
        }
    }
    assert_eq!(method_as_bytes(&Method::Get), b"GET");
    assert_eq!(method_as_bytes(&Method::Post), b"POST");
    assert_eq!(method_as_bytes(&Method::Put), b"PUT");
    assert_eq!(method_as_bytes(&Method::Delete), b"DELETE");
    assert_eq!(method_as_bytes(&Method::Patch), b"PATCH");
    assert_eq!(method_as_bytes(&Method::Head), b"HEAD");
    assert_eq!(method_as_bytes(&Method::Options), b"OPTIONS");
    assert_eq!(method_as_bytes(&Method::Connect), b"CONNECT");
    assert_eq!(method_as_bytes(&Method::Trace), b"TRACE");
    assert_eq!(
        method_as_bytes(&Method::Unknown("PURGE".to_owned())),
        b"PURGE"
    );
    assert!(constant_time_eq_bytes(b"short", b"short"));
    assert!(!constant_time_eq_bytes(b"short", b"shorx"));
    assert!(!constant_time_eq_bytes(b"short", b"longer"));
    assert!(constant_time_eq_bytes(
        b"0123456789abcdef",
        b"0123456789abcdef"
    ));
    assert!(!constant_time_eq_bytes(
        b"0123456789abcdef",
        b"0123456789abcdeg"
    ));
    let long_hdr: String = "X-".to_owned() + &"A".repeat(70);
    let sig_single: String = SigningPlugin::sign_request(
        b"sec",
        &SigningInput::new("GET", "/q", "1700000000", "n1")
            .with_query(&[("only", "one")])
            .with_signed_headers(&[(&long_hdr, "val")]),
    );
    assert_eq!(sig_single.len(), 64);
    let mut req: Request = Request::default();
    let mut vals: VecDeque<String> = VecDeque::new();
    vals.push_back("one".to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_querys().insert("only".to_owned(), vals);
    let mut hasher: Sha256State = Sha256State::new();
    feed_request_query_sorted(&req, &mut hasher);
    assert_eq!(hasher.finalize(), sha256_bytes(b"only=one"));
    let mut req_multi_val: Request = Request::default();
    let mut mvals: VecDeque<String> = VecDeque::new();
    mvals.push_back("b".to_owned());
    mvals.push_back("a".to_owned());
    let _: Option<VecDeque<String>> = req_multi_val.get_mut_querys().insert("k".to_owned(), mvals);
    let mut hasher_multi: Sha256State = Sha256State::new();
    feed_request_query_sorted(&req_multi_val, &mut hasher_multi);
    assert_eq!(hasher_multi.finalize(), sha256_bytes(b"k=a&k=b"));
}

#[test]
fn large_maps_and_ascii_u64_parser_coverage() {
    assert_eq!(parse_ascii_u64(""), None);
    assert_eq!(parse_ascii_u64("abc"), None);
    assert_eq!(parse_ascii_u64("99999999999999999999999999999999"), None);
    assert_eq!(parse_ascii_u64("18446744073709551619"), None);
    assert_eq!(parse_ascii_u64("1700000000"), Some(1_700_000_000));

    let mut small_other: Context = Context::default();
    small_other.set_attribute("other", 1u8);
    assert!(SigningPlugin::get_outcome(&small_other).is_none());

    let mut ctx: Context = Context::default();
    for i in 0..20usize {
        set_req_header(ctx.get_mut_request(), &format!("x-extra-{i}"), "v");
        ctx.set_attribute(format!("attr-{i}"), i);
    }
    assert!(find_header_back_ref(ctx.get_request().get_headers(), "x-missing").is_none());
    set_req_header(ctx.get_mut_request(), DEFAULT_KEY_ID_HEADER, "k1");
    let (kid, ts, nonce, sig): (Option<&str>, Option<&str>, Option<&str>, Option<&str>) =
        extract_signing_headers(
            ctx.get_request().get_headers(),
            DEFAULT_KEY_ID_HEADER,
            DEFAULT_TIMESTAMP_HEADER,
            DEFAULT_NONCE_HEADER,
            DEFAULT_SIGNATURE_HEADER,
        );
    assert_eq!(kid, Some("k1"));
    assert_eq!(ts, None);
    assert_eq!(nonce, None);
    assert_eq!(sig, None);

    assert!(SigningPlugin::get_outcome(&ctx).is_none());
    store_outcome_attr(&mut ctx, SigningOutcome::Verified);
    store_outcome_attr(&mut ctx, SigningOutcome::Bypassed);
    assert_eq!(
        SigningPlugin::get_outcome(&ctx),
        Some(SigningOutcome::Bypassed)
    );

    assert!(constant_time_eq_bytes(
        b"0123456789abcdefghij",
        b"0123456789abcdefghij"
    ));
    assert!(!constant_time_eq_bytes(
        b"0123456789abcdefghij",
        b"0123456789abcdefghiX"
    ));
    assert!(constant_time_eq_bytes(b"0123456789", b"0123456789"));
    assert!(!constant_time_eq_bytes(b"0123456789", b"X123456789"));
    assert!(!constant_time_eq_bytes(b"0123456789", b"012345678X"));

    let (root_mask, has_root, min_l): PrefixFilterMeta =
        build_prefix_filter(&["/".to_owned(), "/api".to_owned()]);
    assert!(has_root);
    assert_eq!(min_l, 1);
    assert!(prefix_filter_may_match(
        "/anything",
        &root_mask,
        has_root,
        min_l
    ));
    let (api_mask, no_root, api_min): PrefixFilterMeta = build_prefix_filter(&["/api".to_owned()]);
    assert!(!no_root);
    assert!(!prefix_filter_may_match("/", &api_mask, false, api_min));
    assert!(!prefix_filter_may_match("/zzz", &api_mask, false, api_min));

    let mut ctx_id_small: Context = Context::default();
    ctx_id_small.set_attribute("short", 1u8);
    let same_len_attr_key: String = "x".repeat(ATTR_SIGNING_IDENTITY_MAP_KEY.len());
    let _: Option<ArcAnySendSync> = ctx_id_small
        .get_mut_attributes()
        .insert(same_len_attr_key, Arc::new(1u8));
    store_identity_reuse(&mut ctx_id_small, "kid-s1", 10, "ns1");
    store_identity_reuse(&mut ctx_id_small, "kid-s2", 11, "ns2");
    assert_eq!(
        SigningPlugin::get_identity(&ctx_id_small)
            .unwrap()
            .get_key_id(),
        "kid-s2"
    );

    let mut ctx_id_large: Context = Context::default();
    for i in 0..20usize {
        ctx_id_large.set_attribute(format!("pad-{i}"), i);
    }
    store_identity_reuse(&mut ctx_id_large, "kid-a", 100, "n1");
    store_identity_reuse(&mut ctx_id_large, "kid-b", 101, "n2");
    let shared_id: ArcAnySendSync = Arc::clone(
        ctx_id_large
            .get_attributes()
            .get(ATTR_SIGNING_IDENTITY_MAP_KEY)
            .unwrap(),
    );
    store_identity_reuse(&mut ctx_id_large, "kid-c", 102, "n3");
    drop(shared_id);
    let _: Option<ArcAnySendSync> = ctx_id_large
        .get_mut_attributes()
        .insert(ATTR_SIGNING_IDENTITY_MAP_KEY.to_owned(), Arc::new(1u8));
    store_identity_reuse(&mut ctx_id_large, "kid-d", 103, "n4");
    assert_eq!(
        SigningPlugin::get_identity(&ctx_id_large)
            .unwrap()
            .get_key_id(),
        "kid-d"
    );

    let mut multi_q_req: Request = Request::default();
    for i in 0..20usize {
        let _: Option<VecDeque<String>> = multi_q_req
            .get_mut_querys()
            .insert(format!("k{i:02}"), VecDeque::from([format!("v{i}")]));
    }
    let mut sha_q1: Sha256State = Sha256State::new();
    feed_request_query_sorted(&multi_q_req, &mut sha_q1);
    let mut single_multi_req: Request = Request::default();
    let _: Option<VecDeque<String>> = single_multi_req.get_mut_querys().insert(
        "dup".to_owned(),
        VecDeque::from(["b".to_owned(), "a".to_owned()]),
    );
    let mut sha_q2: Sha256State = Sha256State::new();
    feed_request_query_sorted(&single_multi_req, &mut sha_q2);

    let long_kid: String = "K".repeat(STACK_IDENTITY_KEY_CAP + 8);
    let long_nonce: String = "N".repeat(STACK_IDENTITY_NONCE_CAP + 8);
    let mut many_cfg: SigningConfig = SigningConfig::default()
        .with_include_prefix("/api/v1")
        .with_key(SigningKey::new(long_kid.clone(), b"secret-long"));
    for i in 0..10usize {
        many_cfg = many_cfg.with_key(SigningKey::new(
            format!("kid-{i}"),
            format!("secret-{i}").into_bytes(),
        ));
    }
    let many_plugin: SigningEngine = SigningPlugin::compile(many_cfg).unwrap();
    let mut ctx_bypass_mask: Context = Context::default();
    ctx_bypass_mask
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/zzz/1".to_owned());
    assert_eq!(
        many_plugin.evaluate_at(&mut ctx_bypass_mask, 1_700_000_000),
        SigningOutcome::Bypassed
    );
    let mut ctx_bypass_prefix: Context = Context::default();
    ctx_bypass_prefix
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/alpha/1".to_owned());
    assert_eq!(
        many_plugin.evaluate_at(&mut ctx_bypass_prefix, 1_700_000_000),
        SigningOutcome::Bypassed
    );
    let mut ctx_long: Context = Context::default();
    ctx_long
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/api/v1/ok".to_owned());
    let sig_in: SigningInput<'_> =
        SigningInput::new("GET", "/api/v1/ok", "1700000000", &long_nonce);
    let sig_hex: String = SigningPlugin::sign_request(b"secret-long", &sig_in);
    let _: Option<VecDeque<String>> = ctx_long.get_mut_request().get_mut_headers().insert(
        DEFAULT_KEY_ID_HEADER.to_owned(),
        VecDeque::from([long_kid.clone()]),
    );
    let _: Option<VecDeque<String>> = ctx_long.get_mut_request().get_mut_headers().insert(
        DEFAULT_TIMESTAMP_HEADER.to_owned(),
        VecDeque::from(["1700000000".to_owned()]),
    );
    let _: Option<VecDeque<String>> = ctx_long.get_mut_request().get_mut_headers().insert(
        DEFAULT_NONCE_HEADER.to_owned(),
        VecDeque::from([long_nonce.clone()]),
    );
    let _: Option<VecDeque<String>> = ctx_long.get_mut_request().get_mut_headers().insert(
        DEFAULT_SIGNATURE_HEADER.to_owned(),
        VecDeque::from([sig_hex]),
    );
    assert_eq!(
        many_plugin.evaluate_at(&mut ctx_long, 1_700_000_000),
        SigningOutcome::Verified
    );
    assert_eq!(
        SigningPlugin::get_identity(&ctx_long).unwrap().get_key_id(),
        long_kid.as_str()
    );
    let mut ctx_unk_key: Context = Context::default();
    ctx_unk_key
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/api/v1/ok".to_owned());
    let _: Option<VecDeque<String>> = ctx_unk_key.get_mut_request().get_mut_headers().insert(
        DEFAULT_KEY_ID_HEADER.to_owned(),
        VecDeque::from(["unknown-kid".to_owned()]),
    );
    let _: Option<VecDeque<String>> = ctx_unk_key.get_mut_request().get_mut_headers().insert(
        DEFAULT_TIMESTAMP_HEADER.to_owned(),
        VecDeque::from(["1700000000".to_owned()]),
    );
    let _: Option<VecDeque<String>> = ctx_unk_key.get_mut_request().get_mut_headers().insert(
        DEFAULT_NONCE_HEADER.to_owned(),
        VecDeque::from(["n-unk".to_owned()]),
    );
    let _: Option<VecDeque<String>> = ctx_unk_key.get_mut_request().get_mut_headers().insert(
        DEFAULT_SIGNATURE_HEADER.to_owned(),
        VecDeque::from(["0".repeat(64)]),
    );
    assert_eq!(
        many_plugin.evaluate_at(&mut ctx_unk_key, 1_700_000_000),
        SigningOutcome::RejectedUnknownKey
    );

    assert_eq!(parse_ascii_u64("18446744073709551615"), Some(u64::MAX));
    assert_eq!(parse_ascii_u64("1844674407370955161a"), None);

    let big_path: String = "/api/v1/".to_owned() + &"p".repeat(STACK_CANONICAL_CAP + 32);
    let big_hdr: String = "X-Custom-Header".to_owned();
    let big_sig_1q: String = SigningPlugin::sign_request(
        b"secret-long",
        &SigningInput::new("POST", &big_path, "1700000000", "n-big-1")
            .with_query(&[("a", "1")])
            .with_signed_headers(&[(&big_hdr, "val")]),
    );
    assert_eq!(big_sig_1q.len(), 64);
    let big_sig_mq: String = SigningPlugin::sign_request(
        b"secret-long",
        &SigningInput::new("POST", &big_path, "1700000000", "n-big-2")
            .with_query(&[("b", "2"), ("a", "1")])
            .with_signed_headers(&[(&big_hdr, "val")]),
    );
    assert_eq!(big_sig_mq.len(), 64);
    let big_sig_0q: String = SigningPlugin::sign_request(
        b"secret-long",
        &SigningInput::new("POST", &big_path, "1700000000", "n-big-3"),
    );
    assert_eq!(big_sig_0q.len(), 64);

    let overflow_cfg: SigningConfig = SigningConfig::with_single_key(SigningKey::new("k1", b"sec"))
        .with_signed_header("x-custom-header");
    let overflow_eng: SigningEngine = SigningPlugin::compile(overflow_cfg).unwrap();
    let mut ctx_ovf: Context = Context::default();
    ctx_ovf
        .get_mut_request()
        .set_method(Method::Post)
        .set_path(big_path.clone());
    set_req_header(ctx_ovf.get_mut_request(), "x-custom-header", "val");
    for i in 0..18usize {
        let _: Option<VecDeque<String>> = ctx_ovf
            .get_mut_request()
            .get_mut_querys()
            .insert(format!("q{i:02}"), VecDeque::from([format!("v{i}")]));
    }
    let q_pairs: Vec<(String, String)> = (0..18usize)
        .map(|i: usize| (format!("q{i:02}"), format!("v{i}")))
        .collect();
    let q_refs: Vec<(&str, &str)> = q_pairs
        .iter()
        .map(|(k, v): &(String, String)| (k.as_str(), v.as_str()))
        .collect();
    let ovf_sig: String = SigningPlugin::sign_request(
        b"sec",
        &SigningInput::new("POST", &big_path, "1700000000", "n-ovf")
            .with_query(&q_refs)
            .with_signed_headers(&[("x-custom-header", "val")]),
    );
    set_req_header(ctx_ovf.get_mut_request(), DEFAULT_KEY_ID_HEADER, "k1");
    set_req_header(
        ctx_ovf.get_mut_request(),
        DEFAULT_TIMESTAMP_HEADER,
        "1700000000",
    );
    set_req_header(ctx_ovf.get_mut_request(), DEFAULT_NONCE_HEADER, "n-ovf");
    set_req_header(
        ctx_ovf.get_mut_request(),
        DEFAULT_SIGNATURE_HEADER,
        &ovf_sig,
    );
    assert_eq!(
        overflow_eng.evaluate_at(&mut ctx_ovf, 1_700_000_000),
        SigningOutcome::Verified
    );

    let mut ctx_ovf_nohdr: Context = Context::default();
    ctx_ovf_nohdr
        .get_mut_request()
        .set_method(Method::Get)
        .set_path(big_path.clone());
    let ovf_sig_2: String = SigningPlugin::sign_request(
        b"sec",
        &SigningInput::new("GET", &big_path, "1700000000", "n-ovf-2")
            .with_signed_headers(&[("x-custom-header", "")]),
    );
    set_req_header(ctx_ovf_nohdr.get_mut_request(), DEFAULT_KEY_ID_HEADER, "k1");
    set_req_header(
        ctx_ovf_nohdr.get_mut_request(),
        DEFAULT_TIMESTAMP_HEADER,
        "1700000000",
    );
    set_req_header(
        ctx_ovf_nohdr.get_mut_request(),
        DEFAULT_NONCE_HEADER,
        "n-ovf-2",
    );
    set_req_header(
        ctx_ovf_nohdr.get_mut_request(),
        DEFAULT_SIGNATURE_HEADER,
        &ovf_sig_2,
    );
    assert_eq!(
        overflow_eng.evaluate_at(&mut ctx_ovf_nohdr, 1_700_000_000),
        SigningOutcome::Verified
    );

    let mut ctx_ka_v: Context = Context::default();
    ctx_ka_v.set_attribute("unrelated_ka_attr", 1u8);
    store_verified_attrs(&mut ctx_ka_v, "k1", 10, "n1");
    store_verified_attrs(&mut ctx_ka_v, "k1", 11, "n1");
    store_verified_attrs(&mut ctx_ka_v, "k2", 12, "n2");
    let shared_id_v: ArcAnySendSync = Arc::clone(
        ctx_ka_v
            .get_attributes()
            .get(ATTR_SIGNING_IDENTITY_MAP_KEY)
            .unwrap(),
    );
    store_outcome_attr(&mut ctx_ka_v, SigningOutcome::Bypassed);
    store_verified_attrs(&mut ctx_ka_v, "k3", 13, "n3");
    drop(shared_id_v);
    let mut ctx_only_out: Context = Context::default();
    store_outcome_attr(&mut ctx_only_out, SigningOutcome::Bypassed);
    store_verified_attrs(&mut ctx_only_out, "k4", 14, "n4");
    let mut ctx_only_id: Context = Context::default();
    store_identity_reuse(&mut ctx_only_id, "k5", 15, "n5");
    store_verified_attrs(&mut ctx_only_id, "k5", 16, "n5");
    let mut ctx_wrong_id: Context = Context::default();
    let _: Option<ArcAnySendSync> = ctx_wrong_id
        .get_mut_attributes()
        .insert(ATTR_SIGNING_IDENTITY_MAP_KEY.to_owned(), Arc::new(1u8));
    store_verified_attrs(&mut ctx_wrong_id, "k6", 17, "n6");
    let mut ctx_big_v: Context = Context::default();
    for i in 0..20usize {
        ctx_big_v.set_attribute(format!("bv-{i}"), i);
    }
    store_verified_attrs(&mut ctx_big_v, "k7", 18, "n7");
    let mut sha_56: Sha256State = Sha256State::new();
    sha_56.update(b"");
    sha_56.update(&[b'a'; 56]);
    let _: [u32; 8] = sha_56.finalize_words();
    let mut sha_chunk: Sha256State = Sha256State::new();
    sha_chunk.update(&[b'b'; 10]);
    sha_chunk.update(&[b'b'; 128]);
    let _: [u32; 8] = sha_chunk.finalize_words();
}
