use super::*;

fn to_hex(bytes: &[u8]) -> String {
    let mut out: String = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[test]
fn test_auth_sha256_hmac_rfc4231_and_jwt_rotation_and_security() {
    assert_eq!(
        to_hex(&JwtCodec::sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        to_hex(&JwtCodec::hmac_sha256(
            b"Jefe",
            b"what do ya want for nothing?"
        )),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    assert_eq!(
        to_hex(&JwtCodec::hmac_sha256(&[0x0bu8; 20], b"Hi There")),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    assert_eq!(
        to_hex(&JwtCodec::hmac_sha256(
            &[0xaau8; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        )),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );
    let codec: JwtCodec = JwtCodec::new(b"primary-key-v2".to_vec())
        .with_key("v1", b"legacy-key-v1".to_vec())
        .with_default_kid("v2")
        .with_leeway_secs(5)
        .with_required_issuer("hyperlane-idp")
        .with_required_audience("orders-api");
    let claims: JwtClaims = JwtClaims::new("user-42", 300)
        .with_roles(["admin", "reader"])
        .with_issuer("hyperlane-idp")
        .with_audience("orders-api");
    let token: String = codec.encode(&claims).unwrap();
    let decoded: JwtClaims = codec.decode(&token).unwrap();
    assert_eq!(decoded.get_sub(), "user-42");
    assert_eq!(
        decoded.get_roles(),
        &vec!["admin".to_owned(), "reader".to_owned()]
    );
    let tampered: String = format!("{token}x");
    assert_eq!(codec.decode(&tampered), Err(AuthError::InvalidCredentials));
    let expired_at: u64 = claims.try_get_exp().unwrap() + 10;
    assert_eq!(
        codec.decode_at(&token, expired_at),
        Err(AuthError::TokenExpired)
    );
    let alg_none_header: String = JwtCodec::base64url_encode(br#"{"alg":"none","typ":"JWT"}"#);
    let payload: String = JwtCodec::base64url_encode(br#"{"sub":"attacker"}"#);
    let forged: String = format!("{alg_none_header}.{payload}.AAAA");
    assert_eq!(codec.decode(&forged), Err(AuthError::UnsupportedAlgorithm));
}

#[tokio::test]
async fn test_auth_composite_jwt_apikey_and_basic_authenticators() {
    let codec: JwtCodec = JwtCodec::new(b"jwt-secret".to_vec());
    let jwt_token: String = codec
        .encode(&JwtClaims::new("alice", 600).with_roles(["editor"]))
        .unwrap();
    let composite: CompositeAuthenticator = CompositeAuthenticator::new(vec![
        Arc::new(JwtAuthenticator::new(codec)),
        Arc::new(ApiKeyAuthenticator::default().with_key("k_live_999", "svc-billing", ["service"])),
        Arc::new(BasicAuthenticator::new().with_user("ops", "s3cr3t", ["ops"])),
    ]);
    let mut jwt_ctx: Context = Context::default();
    jwt_ctx.get_mut_request().get_mut_headers().insert(
        AUTHORIZATION.to_owned(),
        VecDeque::from([format!("Bearer {jwt_token}")]),
    );
    let jwt_principal: AuthPrincipal = composite.authenticate(&jwt_ctx).await.unwrap();
    assert_eq!(jwt_principal.get_subject(), "alice");
    assert_eq!(jwt_principal.get_scheme(), AuthScheme::BearerJwt);
    assert!(jwt_principal.has_role("editor"));
    let mut key_ctx: Context = Context::default();
    key_ctx.get_mut_request().get_mut_headers().insert(
        X_API_KEY.to_owned(),
        VecDeque::from(["k_live_999".to_owned()]),
    );
    let key_principal: AuthPrincipal = composite.authenticate(&key_ctx).await.unwrap();
    assert_eq!(key_principal.get_subject(), "svc-billing");
    assert_eq!(key_principal.get_scheme(), AuthScheme::ApiKey);
    let mut basic_ctx: Context = Context::default();
    basic_ctx.get_mut_request().get_mut_headers().insert(
        AUTHORIZATION.to_owned(),
        VecDeque::from(["Basic b3BzOnMzY3IzdA==".to_owned()]),
    );
    let basic_principal: AuthPrincipal = composite.authenticate(&basic_ctx).await.unwrap();
    assert_eq!(basic_principal.get_subject(), "ops");
    assert_eq!(basic_principal.get_scheme(), AuthScheme::Basic);
    let empty_ctx: Context = Context::default();
    assert_eq!(
        composite.authenticate(&empty_ctx).await,
        Err(AuthError::MissingCredentials)
    );
}

#[test]
fn test_auth_sha256_hw_matches_sw_and_jwt_extra_claims_roundtrip() {
    assert_eq!(
        to_hex(&JwtCodec::sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        to_hex(&JwtCodec::sha256(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    let mut payload: Vec<u8> = Vec::with_capacity(300);
    for len in 0..=300usize {
        payload.clear();
        for i in 0..len {
            payload.push(((i * 31 + 17) & 0xFF) as u8);
        }
        let fast_digest: [u8; 32] = JwtCodec::sha256(&payload);
        let sw_digest: [u8; 32] =
            sha256_words_to_bytes(sha256_finish_words_sw(SHA256_INIT, 0, &payload));
        assert_eq!(fast_digest, sw_digest, "sha256 mismatch at len={len}");
    }
    for key_len in [0usize, 4, 32, 64, 65, 131] {
        let key: Vec<u8> = (0..key_len)
            .map(|i: usize| (i as u8).wrapping_mul(7))
            .collect();
        let precomputed: HmacSha256Key = HmacSha256Key::new(&key);
        for msg_len in [0usize, 1, 55, 56, 64, 128, 256] {
            let msg: Vec<u8> = (0..msg_len)
                .map(|i: usize| (i as u8).wrapping_mul(13))
                .collect();
            let oneshot: [u8; 32] = JwtCodec::hmac_sha256(&key, &msg);
            let keyed: [u8; 32] = precomputed.mac(&msg);
            assert_eq!(oneshot, keyed, "hmac mismatch key={key_len} msg={msg_len}");
        }
    }
    let codec: JwtCodec = JwtCodec::new(b"extra-claims-secret".to_vec());
    let mut claims: JwtClaims = JwtClaims::new("bob", 600)
        .with_roles(["viewer"])
        .with_issuer("idp")
        .with_audience("api");
    claims
        .get_mut_extra()
        .insert("tenant".to_owned(), Value::String("acme".to_owned()));
    claims
        .get_mut_extra()
        .insert("level".to_owned(), Value::from(7u64));
    let token: String = codec.encode(&claims).unwrap();
    let decoded: JwtClaims = codec.decode(&token).unwrap();
    assert_eq!(decoded, claims);
    assert!(from_slice::<JwtClaims>(br#"{"iss":"only"}"#).is_err());
    assert!(from_slice::<JwtClaims>(br#"{"sub":"a","sub":"b"}"#).is_err());
    assert!(from_slice::<JwtClaims>(br#"{"sub":"alice","exp":null,"exp":9999999999}"#).is_err());
    assert!(from_slice::<JwtClaims>(br#"{"sub":"alice","iss":null,"iss":"idp"}"#).is_err());
    assert!(from_slice::<JwtClaims>(br#"{"sub":"alice","aud":null,"aud":"api"}"#).is_err());
    assert!(from_slice::<JwtClaims>(br#"{"sub":"alice","nbf":null,"nbf":0}"#).is_err());
    assert!(from_slice::<JwtClaims>(br#"{"sub":"alice","iat":null,"iat":0}"#).is_err());
    assert!(from_slice::<JwtClaims>(br#"{"sub":"alice","jti":null,"jti":"id"}"#).is_err());
    let dup_payload_b64: String =
        JwtCodec::base64url_encode(br#"{"sub":"alice","exp":null,"exp":9999999999}"#);
    let signing_input: String = format!("{DEFAULT_HS256_HEADER_B64}.{dup_payload_b64}");
    let dup_sig: [u8; 32] = JwtCodec::hmac_sha256(b"extra-claims-secret", signing_input.as_bytes());
    let dup_token: String = format!("{signing_input}.{}", JwtCodec::base64url_encode(&dup_sig));
    assert_eq!(codec.decode(&dup_token), Err(AuthError::InvalidCredentials));
    let escaped_claims: JwtClaims = JwtClaims::new("user\"quoted", 600).with_roles(["a\\b"]);
    let escaped_tok: String = codec.encode(&escaped_claims).unwrap();
    assert_eq!(codec.decode(&escaped_tok).unwrap(), escaped_claims);
    let empty_roles_payload: String = JwtCodec::base64url_encode(br#"{"sub":"u1","roles":[]}"#);
    let er_input: String = format!("{DEFAULT_HS256_HEADER_B64}.{empty_roles_payload}");
    let er_sig: [u8; 32] = JwtCodec::hmac_sha256(b"extra-claims-secret", er_input.as_bytes());
    let er_tok: String = format!("{er_input}.{}", JwtCodec::base64url_encode(&er_sig));
    let er_decoded: JwtClaims = codec.decode(&er_tok).unwrap();
    assert_eq!(er_decoded.get_sub(), "u1");
    assert!(er_decoded.get_roles().is_empty());
    let raw_val: Value = from_slice(
        br#"{"sub":"val-sub","iss":"i","aud":"a","exp":9999999999,"nbf":1,"iat":2,"jti":"j","roles":["r"],"xtra":"v"}"#,
    )
    .unwrap();
    let owned_key_claims: JwtClaims = from_value(raw_val).unwrap();
    assert_eq!(owned_key_claims.get_sub(), "val-sub");
    assert_eq!(owned_key_claims.try_get_iss().as_deref(), Some("i"));
    assert_eq!(owned_key_claims.try_get_aud().as_deref(), Some("a"));
    assert_eq!(owned_key_claims.try_get_jti().as_deref(), Some("j"));
    assert_eq!(strip_auth_scheme("bearer", "bearer"), None);
    let leading_zero_payload: String = JwtCodec::base64url_encode(br#"{"sub":"u1","exp":01}"#);
    let lz_input: String = format!("{DEFAULT_HS256_HEADER_B64}.{leading_zero_payload}");
    let lz_sig: [u8; 32] = JwtCodec::hmac_sha256(b"extra-claims-secret", lz_input.as_bytes());
    let lz_tok: String = format!("{lz_input}.{}", JwtCodec::base64url_encode(&lz_sig));
    assert_eq!(codec.decode(&lz_tok), Err(AuthError::InvalidCredentials));
}

struct CountingRejectAuth {
    calls: Arc<AtomicUsize>,
}

impl Authenticator for CountingRejectAuth {
    fn authenticate<'a>(&'a self, ctx: &'a Context) -> AuthFuture<'a> {
        let res: Result<AuthPrincipal, AuthError> = self.authenticate_sync(ctx).unwrap();
        Box::pin(async move { res })
    }

    fn authenticate_sync(&self, _ctx: &Context) -> Option<Result<AuthPrincipal, AuthError>> {
        let Self { calls } = self;
        calls.fetch_add(1, Ordering::Relaxed);
        Some(Err(AuthError::InvalidCredentials))
    }
}

#[tokio::test]
async fn test_auth_hook_sync_reject_does_not_double_verify() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let mut stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path("/protected".to_owned());
    assert!(AuthPlugin::get().is_none());
    assert_eq!(
        AuthHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let hook_uninit: AuthHook = AuthHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        hook_uninit.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let calls: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let auth: Arc<dyn Authenticator> = Arc::new(CountingRejectAuth {
        calls: Arc::clone(&calls),
    });
    let _: &AuthPlugin = AuthPlugin::init(AuthConfig::default().with_exempt_paths(["/ok"]), auth);
    assert_eq!(AuthHook::try_handle_sync(&mut stream, &mut ctx), None);
    assert_eq!(calls.load(Ordering::Relaxed), 1usize);
    let hook: AuthHook = AuthHook::new(&mut stream, &mut ctx).await;
    let status: Status = hook.handle(&mut stream, &mut ctx).await;
    assert_eq!(status, Status::Reject);
    assert_eq!(calls.load(Ordering::Relaxed), 1usize);
    drop(stream);
    drop(client);
    drop(listener);
}

struct AsyncOnlyAuth {
    result: Result<AuthPrincipal, AuthError>,
}

impl Authenticator for AsyncOnlyAuth {
    fn authenticate<'a>(&'a self, _ctx: &'a Context) -> AuthFuture<'a> {
        let res: Result<AuthPrincipal, AuthError> = self.result.clone();
        Box::pin(async move { res })
    }
}

struct SyncFixedAuth {
    result: Result<AuthPrincipal, AuthError>,
}

impl Authenticator for SyncFixedAuth {
    fn authenticate<'a>(&'a self, _ctx: &'a Context) -> AuthFuture<'a> {
        let res: Result<AuthPrincipal, AuthError> = self.result.clone();
        Box::pin(async move { res })
    }

    fn authenticate_sync(&self, _ctx: &Context) -> Option<Result<AuthPrincipal, AuthError>> {
        Some(self.result.clone())
    }
}

#[test]
fn test_auth_crypto_dispatch_base64_json_fast_parser_and_serde() {
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        let mut block: [u8; 64] = [0x42u8; 64];
        block[0] = 0x11;
        let mut s_sw: [u32; 8] = SHA256_INIT;
        sha256_compress_dispatch(&mut s_sw, &block, false);
        let d_sw: [u8; 32] = sha256_finish_from_dispatch(SHA256_INIT, 0, b"abc", false);
        let m_sw: [u8; 32] = hmac_sha256_dispatch(b"key", b"msg", false);
        let pre: HmacSha256Key = HmacSha256Key::new(b"key");
        let p_sw: [u8; 32] = pre.mac_dispatch(b"msg", false);
        assert_eq!(m_sw, p_sw);
        if has_aarch64_sha2() {
            let mut s_hw: [u32; 8] = SHA256_INIT;
            sha256_compress_dispatch(&mut s_hw, &block, true);
            assert_eq!(s_hw, s_sw);
            assert_eq!(
                sha256_finish_from_dispatch(SHA256_INIT, 0, b"abc", true),
                d_sw
            );
            assert_eq!(hmac_sha256_dispatch(b"key", b"msg", true), m_sw);
            assert_eq!(pre.mac_dispatch(b"msg", true), p_sw);
        }
    }
    let sw_key: HmacSha256Key = HmacSha256Key::new(b"k");
    assert_eq!(sw_key.mac_sw(b"v"), sw_key.mac(b"v"));
    assert!(!JwtCodec::constant_time_eq(b"a", b"ab"));
    let mut tiny_out: [u8; 1] = [0u8; 1];
    assert_eq!(
        decode_base64_into(b"A", &BASE64URL_DECODE_TABLE, &mut tiny_out),
        None
    );
    assert_eq!(
        decode_base64_into(b"AAAA", &BASE64URL_DECODE_TABLE, &mut tiny_out),
        None
    );
    let mut out16: [u8; 16] = [0u8; 16];
    assert_eq!(
        decode_base64_into(b"!!!!", &BASE64URL_DECODE_TABLE, &mut out16),
        None
    );
    assert_eq!(
        decode_base64_into(b"!!", &BASE64URL_DECODE_TABLE, &mut out16),
        None
    );
    assert_eq!(
        decode_base64_into(b"!!!", &BASE64URL_DECODE_TABLE, &mut out16),
        None
    );
    let bad_sig_43: String = "!".repeat(HMAC_SIG_B64_LEN);
    assert_eq!(decode_base64url_32(&bad_sig_43), None);
    let wrong_hdr_same_len: String = format!(
        "{}.eyJzdWIiOiJ1In0.{}",
        "A".repeat(DEFAULT_HS256_HEADER_B64.len()),
        "A".repeat(HMAC_SIG_B64_LEN)
    );
    assert_eq!(
        JwtCodec::new(b"secret").decode(&wrong_hdr_same_len),
        Err(AuthError::InvalidCredentials)
    );
    assert_eq!(JwtCodec::base64url_decode("A"), None);
    assert_eq!(JwtCodec::base64url_decode("YQ").unwrap(), b"a");
    assert_eq!(JwtCodec::base64url_decode("YWI").unwrap(), b"ab");
    assert_eq!(JwtCodec::base64url_decode("YWJj").unwrap(), b"abc");
    assert_eq!(JwtCodec::base64_decode("YWJj").unwrap(), b"abc");
    assert_eq!(JwtCodec::base64_decode("A"), None);
    let _: ArcAnySendSync = auth_reject_token(AuthRejectKind::Unauthorized);
    let _: ArcAnySendSync = auth_reject_token(AuthRejectKind::Forbidden);
    assert_eq!(skip_json_ws(b" \t\n\rx", 0), 4);
    assert_eq!(parse_json_plain_ascii(b"abc", 0), None);
    assert_eq!(parse_json_plain_ascii(b"\"unterminated", 0), None);
    assert_eq!(parse_json_plain_ascii(b"\"a\x01b\"", 0), None);
    assert_eq!(parse_json_plain_ascii(b"\"a\\nb\"", 0), None);
    assert_eq!(parse_json_u64(b"x", 0), None);
    assert_eq!(parse_json_u64(b"0", 0), Some((0, 1)));
    assert_eq!(parse_json_u64(b"0,", 0), Some((0, 1)));
    assert_eq!(parse_json_u64(b"01", 0), None);
    assert_eq!(parse_json_u64(b"123", 0), Some((123, 3)));
    assert_eq!(parse_json_u64(b"123,", 0), Some((123, 3)));
    assert_eq!(parse_json_u64(b"99999999999999999999999999", 0), None);
    assert_eq!(parse_json_ascii_roles(b"x", 0), None);
    assert_eq!(parse_json_ascii_roles(b"[\"a\" x]", 0), None);
    assert!(try_parse_jwt_claims_fast(b"[]").is_none());
    assert!(try_parse_jwt_claims_fast(b"{}").is_none());
    assert!(try_parse_jwt_claims_fast(b"{\"sub\" \"a\"}").is_none());
    assert!(try_parse_jwt_claims_fast(b"{\"sub\":\"a\",\"sub\":\"b\"}").is_none());
    assert!(try_parse_jwt_claims_fast(b"{\"sub\":\"a\",\"iss\":\"1\",\"iss\":\"2\"}").is_none());
    assert!(try_parse_jwt_claims_fast(b"{\"sub\":\"a\",\"aud\":\"1\",\"aud\":\"2\"}").is_none());
    assert!(try_parse_jwt_claims_fast(b"{\"sub\":\"a\",\"jti\":\"1\",\"jti\":\"2\"}").is_none());
    assert!(try_parse_jwt_claims_fast(b"{\"sub\":\"a\",\"exp\":1,\"exp\":2}").is_none());
    assert!(try_parse_jwt_claims_fast(b"{\"sub\":\"a\",\"nbf\":1,\"nbf\":2}").is_none());
    assert!(try_parse_jwt_claims_fast(b"{\"sub\":\"a\",\"iat\":1,\"iat\":2}").is_none());
    assert!(try_parse_jwt_claims_fast(b"{\"sub\":\"a\",\"roles\":[],\"roles\":[]}").is_none());
    assert!(try_parse_jwt_claims_fast(b"{\"sub\":\"a\" \"x\"}").is_none());
    assert!(try_parse_jwt_claims_fast(b"{\"sub\":\"a\"} extra").is_none());
    let fast_jti: JwtClaims = try_parse_jwt_claims_fast(b"{\"sub\":\"u\",\"jti\":\"j1\"}").unwrap();
    assert_eq!(fast_jti.try_get_jti().as_deref(), Some("j1"));
    assert_eq!(strip_auth_scheme("ab", PREFIX_BEARER), None);
    assert_eq!(strip_auth_scheme("Bearer   ", PREFIX_BEARER), None);
    assert_eq!(encode_hs256_header_b64(None), DEFAULT_HS256_HEADER_B64);
    let mut sb_byte: StackJsonBuf = StackJsonBuf::new();
    for _ in 0..(JWT_STACK_ENCODE_CAP + 4) {
        sb_byte.push_byte(b'a');
    }
    assert_eq!(sb_byte.as_slice().len(), JWT_STACK_ENCODE_CAP + 4);
    let mut sb_slice: StackJsonBuf = StackJsonBuf::new();
    let big: Vec<u8> = vec![b'b'; JWT_STACK_ENCODE_CAP + 4];
    sb_slice.push_slice(&big);
    sb_slice.push_slice(b"cd");
    assert_eq!(sb_slice.as_slice().len(), JWT_STACK_ENCODE_CAP + 6);
    let mut sb_write: StackJsonBuf = StackJsonBuf::new();
    assert_eq!(sb_write.write(&big).unwrap(), big.len());
    assert_eq!(sb_write.write(b"ef").unwrap(), 2);
    sb_write.flush().unwrap();
    assert_eq!(sb_write.as_slice().len(), JWT_STACK_ENCODE_CAP + 6);
    let mut sb_num: StackJsonBuf = StackJsonBuf::new();
    write_u64_fast(&mut sb_num, 5);
    write_u64_fast(&mut sb_num, 42);
    write_json_str_fast(&mut sb_num, "a\nb").unwrap();
    let mut min_claims: JwtClaims = JwtClaims::default();
    min_claims.set_sub("min".to_owned());
    let mut sb_min: StackJsonBuf = StackJsonBuf::new();
    write_jwt_claims_json(&min_claims, &mut sb_min).unwrap();
    let mut full_claims: JwtClaims = JwtClaims::new("u", 60)
        .with_issuer("i")
        .with_audience("a")
        .with_roles(["r1", "r2"]);
    full_claims.set_jti(Some("j9".to_owned()));
    full_claims
        .get_mut_extra()
        .insert("k".to_owned(), Value::Bool(true));
    let mut sb_full: StackJsonBuf = StackJsonBuf::new();
    write_jwt_claims_json(&full_claims, &mut sb_full).unwrap();
    let ser_min: Vec<u8> = to_vec(&min_claims).unwrap();
    assert!(!ser_min.is_empty());
    let ser_full: Vec<u8> = to_vec(&full_claims).unwrap();
    let de_full: JwtClaims = from_slice(&ser_full).unwrap();
    assert_eq!(de_full, full_claims);
    let escaped_keys_json: &[u8] = br#"{"\u0073ub":"s","\u0069ss":"i","\u0061ud":"a","\u0065xp":10,"\u006ebf":5,"\u0069at":5,"\u006ati":"j","\u0072oles":["r"],"\u0078k":1}"#;
    let de_escaped: JwtClaims = from_slice(escaped_keys_json).unwrap();
    assert_eq!(de_escaped.get_sub(), "s");
    assert!(from_slice::<JwtClaims>(b"123").is_err());
    assert!(from_slice::<JwtClaimField>(b"123").is_err());
    assert!(from_slice::<JwtClaims>(br#"{"sub":"a","roles":[],"roles":[]}"#).is_err());
    assert_eq!(
        format!("{}", AuthError::MissingCredentials),
        MSG_AUTH_MISSING
    );
    assert_eq!(
        format!("{}", AuthError::InvalidCredentials),
        MSG_AUTH_INVALID
    );
    assert_eq!(format!("{}", AuthError::TokenExpired), MSG_AUTH_EXPIRED);
    assert_eq!(
        format!("{}", AuthError::TokenNotYetValid),
        MSG_AUTH_NOT_YET_VALID
    );
    assert_eq!(
        format!("{}", AuthError::UnsupportedAlgorithm),
        MSG_AUTH_UNSUPPORTED_ALG
    );
    assert_eq!(
        format!("{}", AuthError::ClaimMismatch),
        MSG_AUTH_CLAIM_MISMATCH
    );
    assert_eq!(format!("{}", AuthError::Forbidden), MSG_AUTH_FORBIDDEN);
}

#[tokio::test]
async fn test_auth_jwt_codec_authenticators_and_plugin_hook_matrix() {
    let codec_kid: JwtCodec = JwtCodec::new(b"s1".to_vec())
        .with_key("k1", b"k1-sec".to_vec())
        .with_default_kid("k1")
        .with_key("k1", b"k1-sec-v2".to_vec())
        .with_leeway_secs(2)
        .with_required_issuer("iss-ok")
        .with_required_audience("aud-ok");
    let plain_codec: JwtCodec = JwtCodec::new(b"s1".to_vec());
    let plain_tok: String = plain_codec
        .encode(
            &JwtClaims::new("u1", 300)
                .with_issuer("iss-ok")
                .with_audience("aud-ok"),
        )
        .unwrap();
    assert_eq!(codec_kid.decode(&plain_tok).unwrap().get_sub(), "u1");
    assert_eq!(
        codec_kid.decode("nodot"),
        Err(AuthError::InvalidCredentials)
    );
    assert_eq!(codec_kid.decode("a.b"), Err(AuthError::InvalidCredentials));
    assert_eq!(
        codec_kid.decode("a.b.c.d"),
        Err(AuthError::InvalidCredentials)
    );
    assert_eq!(codec_kid.decode(".b.c"), Err(AuthError::InvalidCredentials));
    assert_eq!(codec_kid.decode("a..c"), Err(AuthError::InvalidCredentials));
    assert_eq!(codec_kid.decode("a.b."), Err(AuthError::InvalidCredentials));
    let long_hdr_json: String = format!(
        "{{\"alg\":\"HS256\",\"typ\":\"JWT\",\"pad\":\"{}\"}}",
        "p".repeat(JWT_STACK_HEADER_CAP + 16)
    );
    let long_hdr_b64: String = JwtCodec::base64url_encode(long_hdr_json.as_bytes());
    let min_pay_b64: String = JwtCodec::base64url_encode(br#"{"sub":"u1"}"#);
    let lh_input: String = format!("{long_hdr_b64}.{min_pay_b64}");
    let lh_sig: [u8; 32] = JwtCodec::hmac_sha256(b"s1", lh_input.as_bytes());
    let lh_tok: String = format!("{lh_input}.{}", JwtCodec::base64url_encode(&lh_sig));
    assert_eq!(plain_codec.decode(&lh_tok).unwrap().get_sub(), "u1");
    let kid_hdr_b64: String = JwtCodec::base64url_encode(br#"{"alg":"HS256","kid":"k1"}"#);
    let kh_input: String = format!("{kid_hdr_b64}.{min_pay_b64}");
    let kh_sig: [u8; 32] = JwtCodec::hmac_sha256(b"k1-sec-v2", kh_input.as_bytes());
    let kh_tok: String = format!("{kh_input}.{}", JwtCodec::base64url_encode(&kh_sig));
    let codec_no_req: JwtCodec =
        JwtCodec::new(b"s1".to_vec()).with_key("k1", b"k1-sec-v2".to_vec());
    assert_eq!(codec_no_req.decode(&kh_tok).unwrap().get_sub(), "u1");
    let bad_kid_hdr: String = JwtCodec::base64url_encode(br#"{"alg":"HS256","kid":"missing"}"#);
    let bkh_tok: String = format!(
        "{bad_kid_hdr}.{min_pay_b64}.{}",
        JwtCodec::base64url_encode(&kh_sig)
    );
    assert_eq!(
        codec_no_req.decode(&bkh_tok),
        Err(AuthError::InvalidCredentials)
    );
    let wrong_sig_tok: String = format!(
        "{DEFAULT_HS256_HEADER_B64}.{min_pay_b64}.{}",
        JwtCodec::base64url_encode(&[7u8; 32])
    );
    assert_eq!(
        plain_codec.decode(&wrong_sig_tok),
        Err(AuthError::InvalidCredentials)
    );
    let mut med_claims: JwtClaims = JwtClaims::default();
    med_claims.set_sub("m".repeat(300));
    let med_tok: String = plain_codec.encode(&med_claims).unwrap();
    assert_eq!(plain_codec.decode(&med_tok).unwrap().get_sub().len(), 300);
    let mut huge_claims: JwtClaims = JwtClaims::default();
    huge_claims.set_sub("h".repeat(JWT_STACK_PAYLOAD_CAP + 64));
    let huge_tok: String = plain_codec.encode(&huge_claims).unwrap();
    assert_eq!(
        plain_codec.decode(&huge_tok).unwrap().get_sub().len(),
        JWT_STACK_PAYLOAD_CAP + 64
    );
    let mut nbf_only: JwtClaims = JwtClaims::default();
    nbf_only
        .set_sub("future".to_owned())
        .set_nbf(Some(9_999_999_999));
    let nbf_tok: String = plain_codec.encode(&nbf_only).unwrap();
    assert_eq!(
        plain_codec.decode_at(&nbf_tok, 1_000),
        Err(AuthError::TokenNotYetValid)
    );
    let mut exp_only: JwtClaims = JwtClaims::default();
    exp_only.set_sub("exp-ok".to_owned()).set_exp(Some(2_000));
    let exp_tok: String = plain_codec.encode(&exp_only).unwrap();
    assert_eq!(
        plain_codec.decode_at(&exp_tok, 1_000).unwrap().get_sub(),
        "exp-ok"
    );
    let bad_iss_tok: String = plain_codec
        .encode(
            &JwtClaims::new("u", 60)
                .with_issuer("wrong")
                .with_audience("aud-ok"),
        )
        .unwrap();
    assert_eq!(
        codec_kid.decode(&bad_iss_tok),
        Err(AuthError::ClaimMismatch)
    );
    let bad_aud_tok: String = plain_codec
        .encode(
            &JwtClaims::new("u", 60)
                .with_issuer("iss-ok")
                .with_audience("wrong"),
        )
        .unwrap();
    assert_eq!(
        codec_kid.decode(&bad_aud_tok),
        Err(AuthError::ClaimMismatch)
    );
    let jwt_auth: JwtAuthenticator = JwtAuthenticator::new(plain_codec);
    let empty_ctx: Context = Context::default();
    assert_eq!(
        jwt_auth.authenticate(&empty_ctx).await,
        Err(AuthError::MissingCredentials)
    );
    let api_auth: ApiKeyAuthenticator = ApiKeyAuthenticator::default()
        .with_key("k1", "s1", ["r1"])
        .with_key("k2", "s2", ["r2"]);
    let mut bad_api_ctx: Context = Context::default();
    bad_api_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(X_API_KEY.to_owned(), VecDeque::from(["wrong".to_owned()]));
    assert_eq!(
        api_auth.authenticate(&bad_api_ctx).await,
        Err(AuthError::InvalidCredentials)
    );
    let mut ok_api_ctx: Context = Context::default();
    ok_api_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(X_API_KEY.to_owned(), VecDeque::from(["k2".to_owned()]));
    assert_eq!(
        api_auth
            .authenticate(&ok_api_ctx)
            .await
            .unwrap()
            .get_subject(),
        "s2"
    );
    let long_pass: String = "p".repeat(BASIC_STACK_CAP + 20);
    let basic_auth: BasicAuthenticator =
        BasicAuthenticator::default().with_user("u", &long_pass, ["r"]);
    let mut basic_ctx: Context = Context::default();
    basic_ctx.get_mut_request().get_mut_headers().insert(
        AUTHORIZATION.to_owned(),
        VecDeque::from(["Bearer x".to_owned()]),
    );
    assert_eq!(
        basic_auth.authenticate(&basic_ctx).await,
        Err(AuthError::MissingCredentials)
    );
    basic_ctx.get_mut_request().get_mut_headers().insert(
        AUTHORIZATION.to_owned(),
        VecDeque::from(["Basic !!!!".to_owned()]),
    );
    assert_eq!(
        basic_auth.authenticate(&basic_ctx).await,
        Err(AuthError::InvalidCredentials)
    );
    let long_cred_b64: String = JwtCodec::base64url_encode(format!("u:{long_pass}").as_bytes())
        .replace('-', "+")
        .replace('_', "/");
    basic_ctx.get_mut_request().get_mut_headers().insert(
        AUTHORIZATION.to_owned(),
        VecDeque::from([format!("Basic {long_cred_b64}")]),
    );
    assert_eq!(
        basic_auth
            .authenticate(&basic_ctx)
            .await
            .unwrap()
            .get_subject(),
        "u"
    );
    let bad_long_b64: String = "!".repeat(400);
    basic_ctx.get_mut_request().get_mut_headers().insert(
        AUTHORIZATION.to_owned(),
        VecDeque::from([format!("Basic {bad_long_b64}")]),
    );
    assert_eq!(
        basic_auth.authenticate(&basic_ctx).await,
        Err(AuthError::InvalidCredentials)
    );
    let no_colon_b64: String = JwtCodec::base64url_encode(b"nocolon");
    basic_ctx.get_mut_request().get_mut_headers().insert(
        AUTHORIZATION.to_owned(),
        VecDeque::from([format!("Basic {no_colon_b64}")]),
    );
    assert_eq!(
        basic_auth.authenticate(&basic_ctx).await,
        Err(AuthError::InvalidCredentials)
    );
    let bad_pass_b64: String = JwtCodec::base64url_encode(b"u:wrong");
    basic_ctx.get_mut_request().get_mut_headers().insert(
        AUTHORIZATION.to_owned(),
        VecDeque::from([format!("Basic {bad_pass_b64}")]),
    );
    assert_eq!(
        basic_auth.authenticate(&basic_ctx).await,
        Err(AuthError::InvalidCredentials)
    );
    let ok_principal: AuthPrincipal = AuthPrincipal {
        subject: "alice".to_owned(),
        roles: vec!["admin".to_owned(), "editor".to_owned()],
        scheme: AuthScheme::Custom,
        claims: None,
    };
    let async_err: Arc<dyn Authenticator> = Arc::new(AsyncOnlyAuth {
        result: Err(AuthError::InvalidCredentials),
    });
    let async_ok: Arc<dyn Authenticator> = Arc::new(AsyncOnlyAuth {
        result: Ok(ok_principal.clone()),
    });
    let comp_async: CompositeAuthenticator =
        CompositeAuthenticator::new(vec![Arc::clone(&async_err), Arc::clone(&async_ok)]);
    assert!(comp_async.authenticate_sync(&empty_ctx).is_none());
    assert_eq!(
        comp_async
            .authenticate(&empty_ctx)
            .await
            .unwrap()
            .get_subject(),
        "alice"
    );
    let comp_sync: CompositeAuthenticator = CompositeAuthenticator::new(vec![
        Arc::new(SyncFixedAuth {
            result: Err(AuthError::MissingCredentials),
        }),
        Arc::new(SyncFixedAuth {
            result: Err(AuthError::InvalidCredentials),
        }),
    ]);
    assert_eq!(
        comp_sync.authenticate_sync(&empty_ctx),
        Some(Err(AuthError::InvalidCredentials))
    );
    let comp_sync_ok: CompositeAuthenticator =
        CompositeAuthenticator::new(vec![Arc::new(SyncFixedAuth {
            result: Ok(ok_principal.clone()),
        })]);
    assert!(comp_sync_ok.authenticate_sync(&empty_ctx).unwrap().is_ok());
    let plugin_no_exempt: AuthPlugin =
        AuthPlugin::new_plugin(AuthConfig::default(), Arc::clone(&async_ok));
    assert!(!plugin_no_exempt.is_exempt_path("/any"));
    assert!(plugin_no_exempt.is_authorized(&ok_principal));
    assert!(plugin_no_exempt.get_config().get_exempt_paths().is_empty());
    let plugin_small_exempt: AuthPlugin = AuthPlugin::new_plugin(
        AuthConfig::default()
            .with_exempt_paths(["/ok"])
            .with_required_roles(["admin", "ops"]),
        Arc::clone(&async_ok),
    );
    assert!(plugin_small_exempt.is_exempt_path("/ok"));
    assert!(!plugin_small_exempt.is_exempt_path("/no"));
    assert!(!plugin_small_exempt.is_exempt_path("/other"));
    assert!(plugin_small_exempt.is_authorized(&ok_principal));
    let mut cfg_all_roles: AuthConfig = AuthConfig::default()
        .with_exempt_paths(["/1", "/2", "/3", "/4", "/5"])
        .with_required_roles(["admin", "ops"]);
    cfg_all_roles.set_require_all_roles(true);
    let plugin_big_exempt: AuthPlugin =
        AuthPlugin::new_plugin(cfg_all_roles, Arc::clone(&async_ok));
    assert!(plugin_big_exempt.is_exempt_path("/1"));
    assert!(!plugin_big_exempt.is_exempt_path("/9"));
    assert!(!plugin_big_exempt.is_authorized(&ok_principal));
    let mut p_ctx: Context = Context::default();
    AuthPlugin::put_principal(&mut p_ctx, ok_principal.clone());
    assert_eq!(
        AuthPlugin::principal(&p_ctx).unwrap().get_subject(),
        "alice"
    );
    AuthPlugin::put_principal(&mut p_ctx, ok_principal.clone());
    let shared_p: ArcAnySendSync = Arc::clone(
        p_ctx
            .get_attributes()
            .get(ATTR_AUTH_PRINCIPAL_MAP_KEY)
            .unwrap(),
    );
    AuthPlugin::put_principal(&mut p_ctx, ok_principal.clone());
    drop(shared_p);
    let _: Option<ArcAnySendSync> = p_ctx.get_mut_attributes().insert(
        ATTR_AUTH_PRINCIPAL_MAP_KEY.to_owned(),
        Arc::new("wrong-type".to_owned()),
    );
    AuthPlugin::put_principal(&mut p_ctx, ok_principal.clone());
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let mut stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    let mut exempt_ctx: Context = Context::default();
    exempt_ctx.get_mut_request().set_path("/ok".to_owned());
    assert_eq!(
        AuthHook::try_handle_sync_with(&plugin_small_exempt, &mut exempt_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        AuthHook::handle_with(&plugin_small_exempt, &mut stream, &mut exempt_ctx).await,
        Status::Continue
    );
    let sync_ok_plugin: AuthPlugin = AuthPlugin::new_plugin(
        AuthConfig::default().with_required_roles(["admin"]),
        Arc::new(SyncFixedAuth {
            result: Ok(ok_principal.clone()),
        }),
    );
    let mut h_ctx: Context = Context::default();
    assert_eq!(
        AuthHook::try_handle_sync_with(&sync_ok_plugin, &mut h_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        AuthHook::handle_with(&sync_ok_plugin, &mut stream, &mut h_ctx).await,
        Status::Continue
    );
    let sync_unauth_role_plugin: AuthPlugin = AuthPlugin::new_plugin(
        AuthConfig::default().with_required_roles(["superadmin"]),
        Arc::new(SyncFixedAuth {
            result: Ok(ok_principal.clone()),
        }),
    );
    let mut r403_ctx: Context = Context::default();
    assert_eq!(
        AuthHook::try_handle_sync_with(&sync_unauth_role_plugin, &mut r403_ctx),
        None
    );
    assert_eq!(
        AuthHook::handle_with(&sync_unauth_role_plugin, &mut stream, &mut r403_ctx).await,
        Status::Reject
    );
    let mut direct_403_ctx: Context = Context::default();
    assert_eq!(
        AuthHook::handle_with(&sync_unauth_role_plugin, &mut stream, &mut direct_403_ctx).await,
        Status::Reject
    );
    let sync_forb_plugin: AuthPlugin = AuthPlugin::new_plugin(
        AuthConfig::default(),
        Arc::new(SyncFixedAuth {
            result: Err(AuthError::Forbidden),
        }),
    );
    let mut sf_ctx: Context = Context::default();
    assert_eq!(
        AuthHook::try_handle_sync_with(&sync_forb_plugin, &mut sf_ctx),
        None
    );
    let mut sf_direct_ctx: Context = Context::default();
    assert_eq!(
        AuthHook::handle_with(&sync_forb_plugin, &mut stream, &mut sf_direct_ctx).await,
        Status::Reject
    );
    let async_err_plugin: AuthPlugin =
        AuthPlugin::new_plugin(AuthConfig::default(), Arc::clone(&async_err));
    let mut ae_ctx: Context = Context::default();
    assert_eq!(
        AuthHook::handle_with(&async_err_plugin, &mut stream, &mut ae_ctx).await,
        Status::Reject
    );
    let async_ok_plugin: AuthPlugin =
        AuthPlugin::new_plugin(AuthConfig::default(), Arc::clone(&async_ok));
    let mut ao_ctx: Context = Context::default();
    assert_eq!(
        AuthHook::handle_with(&async_ok_plugin, &mut stream, &mut ao_ctx).await,
        Status::Continue
    );
    let mut h2_401_ctx: Context = Context::default();
    h2_401_ctx.get_mut_request().set_version(HttpVersion::Http2);
    assert_eq!(
        AuthHook::handle_with(&async_err_plugin, &mut stream, &mut h2_401_ctx).await,
        Status::Reject
    );
    assert_eq!(h2_401_ctx.get_response().get_status_code(), 401);
    let mut h2_403_ctx: Context = Context::default();
    h2_403_ctx.get_mut_request().set_version(HttpVersion::Http2);
    assert_eq!(
        AuthHook::handle_with(&sync_forb_plugin, &mut stream, &mut h2_403_ctx).await,
        Status::Reject
    );
    assert_eq!(h2_403_ctx.get_response().get_status_code(), 403);
    let mut indexed_api_auth: ApiKeyAuthenticator = ApiKeyAuthenticator::default();
    for idx in 0..10usize {
        indexed_api_auth = indexed_api_auth.with_key(
            format!("indexed-key-{idx}"),
            format!("svc-{idx}"),
            ["reader"],
        );
    }
    let mut idx_hit_ctx: Context = Context::default();
    idx_hit_ctx.get_mut_request().get_mut_headers().insert(
        X_API_KEY.to_owned(),
        VecDeque::from(["indexed-key-7".to_owned()]),
    );
    assert_eq!(
        indexed_api_auth
            .authenticate(&idx_hit_ctx)
            .await
            .unwrap()
            .get_subject(),
        "svc-7"
    );
    let mut idx_miss_ctx: Context = Context::default();
    idx_miss_ctx.get_mut_request().get_mut_headers().insert(
        X_API_KEY.to_owned(),
        VecDeque::from(["unknown-key".to_owned()]),
    );
    assert_eq!(
        indexed_api_auth.authenticate(&idx_miss_ctx).await,
        Err(AuthError::InvalidCredentials)
    );
    drop(stream);
    drop(client);
    drop(listener);
}

#[test]
fn test_auth_wave10_small_and_large_map_helpers() {
    let mut req_two: Request = Request::default();
    let _: Option<VecDeque<String>> = req_two
        .get_mut_headers()
        .insert("host".to_owned(), VecDeque::from(["a".to_owned()]));
    let _: Option<VecDeque<String>> = req_two
        .get_mut_headers()
        .insert("x-api-key".to_owned(), VecDeque::from(["k1".to_owned()]));
    assert_eq!(request_header_back(&req_two, "x-api-key"), Some("k1"));
    assert_eq!(request_header_back(&req_two, "missing"), None);

    let mut ctx: Context = Context::default();
    assert!(AuthPlugin::principal(&ctx).is_none());
    ctx.set_attribute("a", "1".to_owned());
    ctx.set_attribute("b", "2".to_owned());
    ctx.set_attribute("c", "3".to_owned());
    let principal: AuthPrincipal = AuthPrincipal {
        subject: "s".to_owned(),
        roles: Vec::new(),
        scheme: AuthScheme::ApiKey,
        claims: None,
    };
    AuthPlugin::put_principal(&mut ctx, principal.clone());
    AuthPlugin::put_principal(&mut ctx, principal);
    assert!(AuthPlugin::principal(&ctx).is_some());
    AuthPlugin::stash_reject(&mut ctx, AuthRejectKind::Unauthorized);
    AuthPlugin::stash_reject(&mut ctx, AuthRejectKind::Forbidden);
    assert_eq!(
        AuthPlugin::take_stashed_reject(&mut ctx),
        Some(AuthRejectKind::Forbidden)
    );
}

#[test]
fn test_auth_wave15_simd_json_and_mask_large_map_edges() {
    let mut big_req: Request = Request::default();
    for i in 0..24usize {
        let _: Option<VecDeque<String>> = big_req
            .get_mut_headers()
            .insert(format!("x-h-{i}"), VecDeque::from([format!("v-{i}")]));
    }
    assert_eq!(request_header_back(&big_req, "x-h-3"), Some("v-3"));
    assert_eq!(request_header_back(&big_req, "x-missing"), None);

    let mut big_ctx: Context = Context::default();
    for i in 0..24usize {
        big_ctx.set_attribute(format!("k{i}"), i);
    }
    let principal: AuthPrincipal = AuthPrincipal {
        subject: "big".to_owned(),
        roles: Vec::new(),
        scheme: AuthScheme::ApiKey,
        claims: None,
    };
    AuthPlugin::put_principal(&mut big_ctx, principal.clone());
    AuthPlugin::put_principal(&mut big_ctx, principal);
    assert!(AuthPlugin::principal(&big_ctx).is_some());

    let (root_mask, has_root): ([u64; 4], bool) = build_exempt_mask(&["/".to_owned()]);
    assert!(has_root);
    assert!(exempt_mask_may_match("/anything", &root_mask, has_root));
    let (non_root_mask, no_root): ([u64; 4], bool) = build_exempt_mask(&["/healthz".to_owned()]);
    assert!(!no_root);
    assert!(!exempt_mask_may_match("/", &non_root_mask, no_root));
    assert!(!exempt_mask_may_match("/api", &non_root_mask, no_root));

    let plugin: AuthPlugin = AuthPlugin::new_plugin(
        AuthConfig::default().with_exempt_paths(["/healthz"]),
        Arc::new(ApiKeyAuthenticator::default()),
    );
    assert!(!plugin.is_exempt_path("/api"));
    assert!(!plugin.is_exempt_path("/hxxxxxx"));

    let mut small_miss_ctx: Context = Context::default();
    small_miss_ctx.set_attribute("other", 1u8);
    assert!(AuthPlugin::principal(&small_miss_ctx).is_none());

    let mut buf: StackJsonBuf = StackJsonBuf::new();
    write_json_str_fast(&mut buf, "01234\"56789abcdef_long").unwrap();
    write_json_str_fast(&mut buf, "0123456789abcdef\"escaped").unwrap();
    write_json_str_fast(&mut buf, "short\"esc").unwrap();
    write_json_str_fast(&mut buf, "0123456789abcdef_plain_long_str").unwrap();
    assert!(!buf.as_slice().is_empty());

    let long_plain_json: &[u8] = br#""0123456789abcdef_long_plain""#;
    assert!(parse_json_plain_ascii(long_plain_json, 0).is_some());
    let long_esc_json: &[u8] = br#""0123456789abcdef\n""#;
    assert!(parse_json_plain_ascii(long_esc_json, 0).is_none());
}

#[test]
fn test_auth_r88_u64_padded_jwt_long_exempt_and_reject_slot() {
    assert_eq!(
        parse_json_u64(b"18446744073709551615,", 0),
        Some((u64::MAX, 20))
    );
    assert_eq!(parse_json_u64(b"99999999999999999999,", 0), None);
    let codec: JwtCodec = JwtCodec::new(b"r88-pad-secret-key-32-bytes-long");
    let claims: JwtClaims = JwtClaims::new("u1", 3600);
    let tok: String = codec.encode(&claims).unwrap();
    let parts: Vec<&str> = tok.split('.').collect();
    let padded_payload: String = format!("{}=", parts[1]);
    let signing: String = format!("{}.{padded_payload}", parts[0]);
    let sig: [u8; 32] =
        JwtCodec::hmac_sha256(b"r88-pad-secret-key-32-bytes-long", signing.as_bytes());
    let padded_tok: String = format!("{signing}.{}", JwtCodec::base64url_encode(&sig));
    assert_eq!(codec.decode(&padded_tok).unwrap().get_sub(), "u1");
    let long_exempt: String = format!("/{}", "p".repeat(66));
    let long_other: String = format!("/{}", "q".repeat(66));
    let plugin: AuthPlugin = AuthPlugin::new_plugin(
        AuthConfig::default().with_exempt_paths(["/healthz", long_exempt.as_str()]),
        Arc::new(ApiKeyAuthenticator::default()),
    );
    assert!(plugin.is_exempt_path(long_exempt.as_str()));
    assert!(!plugin.is_exempt_path(long_other.as_str()));
    assert!(!plugin.is_exempt_path("/healthx"));
    assert!(!plugin.is_exempt_path("/1234567890"));
    let mut ctx: Context = Context::default();
    AuthPlugin::stash_reject(&mut ctx, AuthRejectKind::Unauthorized);
    assert_eq!(
        AuthPlugin::take_stashed_reject(&mut ctx),
        Some(AuthRejectKind::Unauthorized)
    );
    assert_eq!(AuthPlugin::take_stashed_reject(&mut ctx), None);
    ctx.get_mut_attributes()
        .insert(ATTR_AUTH_REJECT_MAP_KEY.to_owned(), Arc::new(9u8));
    assert_eq!(AuthPlugin::take_stashed_reject(&mut ctx), None);
    AuthPlugin::stash_reject(&mut ctx, AuthRejectKind::Forbidden);
    assert_eq!(
        AuthPlugin::take_stashed_reject(&mut ctx),
        Some(AuthRejectKind::Forbidden)
    );
}
