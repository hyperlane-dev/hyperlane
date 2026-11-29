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
        to_hex(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        to_hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    assert_eq!(
        to_hex(&hmac_sha256(&[0x0bu8; 20], b"Hi There")),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    assert_eq!(
        to_hex(&hmac_sha256(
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
    let alg_none_header: String = base64url_encode(br#"{"alg":"none","typ":"JWT"}"#);
    let payload: String = base64url_encode(br#"{"sub":"attacker"}"#);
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
        to_hex(&sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        to_hex(&sha256(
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
        let fast_digest: [u8; 32] = sha256(&payload);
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
            let oneshot: [u8; 32] = hmac_sha256(&key, &msg);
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
        base64url_encode(br#"{"sub":"alice","exp":null,"exp":9999999999}"#);
    let signing_input: String = format!("{DEFAULT_HS256_HEADER_B64}.{dup_payload_b64}");
    let dup_sig: [u8; 32] = hmac_sha256(b"extra-claims-secret", signing_input.as_bytes());
    let dup_token: String = format!("{signing_input}.{}", base64url_encode(&dup_sig));
    assert_eq!(codec.decode(&dup_token), Err(AuthError::InvalidCredentials));
}
