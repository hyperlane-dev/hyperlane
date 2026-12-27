use super::*;

const TEST_RSA_N_B64U: &str = "tjjAj1oYkhfeepwSK1BnVASm9VV03Yg1PmkNmX3EhFPmCfzoc-YcuyxbyUmvbwQO-g3aZiOjAlQidPdSj4f4IOxzIPc_RmbxTfDBtY3mwdnY1OoVot2NtxiUUdLRCgEACIDnSub6CbrCDP-C7KX3123RMU5yRnvlaypFt0hF16o6x3cK6CSIw017Z5L2zKSumsXVZXlnpTxbEFJUt18ZIx0vHzzIEqnCPDFbaAGl4z0aZBZnn0rHEEkt8NiIsEHAfBSL2YfyelV_QUi-XdrHDWSpWl9PRCBYUzfk8V4koIykidiwDmjAzhujowQRStmONzMCGQf2iFyDYXDghFFBBw";
const TEST_RSA_E_B64U: &str = "AQAB";
const TEST_RSA_PK8_B64U: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC2OMCPWhiSF956nBIrUGdUBKb1VXTdiDU-aQ2ZfcSEU-YJ_Ohz5hy7LFvJSa9vBA76DdpmI6MCVCJ091KPh_gg7HMg9z9GZvFN8MG1jebB2djU6hWi3Y23GJRR0tEKAQAIgOdK5voJusIM_4LspffXbdExTnJGe-VrKkW3SEXXqjrHdwroJIjDTXtnkvbMpK6axdVleWelPFsQUlS3XxkjHS8fPMgSqcI8MVtoAaXjPRpkFmefSscQSS3w2IiwQcB8FIvZh_J6VX9BSL5d2scNZKlaX09EIFhTN-TxXiSgjKSJ2LAOaMDOG6OjBBFK2Y43MwIZB_aIXINhcOCEUUEHAgMBAAECggEAUZBvqPsEGoiyniE0BM1Vowb-ELyyteKdKpVtb_Iav7yqMHhTOGWdIK8HWr8v1rpzVbxTsPpsocM1NTPrcbHEAEC2e-AQI5w6kM-edXzR-J1hcFRjYOZY48cNxN5fkWHHOQcyAJYI_8fnyleoq_LSUEyoobBieGhG1cQzNooUMScQGN-5MtfOpcLBH0NRv_Hlvh8RpEQ8T9b1a4SJslkc2Et5S50N4f4bDIvw5AcnPI4cgwxRqbWu2HHE7EBKOkjCI0rjjtXyxyz7XcVeMY9FJ9jL28gU7N8-YCRz6q4Ql0EdPT3LqQhtKVQtDmLK26sGqCh3nRtzBg-tvIPhxYRCcQKBgQDu1k2Cn2tPbnHblmKCwwOna8ciwlJs2cqiZ9fm2G_Qn4htGHCxj680AnFP7Ksxfrqec-y55v60BQKmpy-hDyhIoY2nZ7r4n5LnoUqL77SU297uO2-A5XW2F4Nwv-lkdGY-P5NipFrC8HvAZoCqZCCZh2_yrLF4R-mqlgYgokPXfwKBgQDDUPCvfRESd1e2Gu07FZi0l9uFsQUqxhwb_-UNEw18JZLOg4jjLinNTkaQde959EEPFDSz-gzntuiL7iGpaT1QaHw0D7LVfS0fwZEzKfi5K2NMMs7h74VVVFnO7ty4GO-rbeSjAgxU9goE86VhxBHIZ8GYnKGctCjYdhcDfGKaeQKBgAgjQybVObnOIJED0b102ZYFxRY5Gsfcr9vSv_d8nmq0VNiqwYQ7ShPylVvMy5R3JfKqLoGzDjCiDxIQlj3dn1jCMGpozWUVQtMjmr-j3jpIN5NUcRsqNlWK_Y6E63XhxW4Pin0M7o6_1OecVnv3x2iTxcu1-KIJiTunuvO3s6oPAoGAQJmIwcIv31exnv2Q8TXXaAPCC5ndB6S2r1wXuhdPInya7cr7f4hJMypslGMtbbynuAEK3Wwa0JjimUWNxKaWLP4h9mYq1Amu3w36pF2Bcl0zXoR_gKLkCrD3c0X1or48pwqV0IRg58joz3J2hLuA1jPbCErl-RptWArW2cROKKECgYEAijLcwh4FdcKvnAwtZ9qLfIFeYw-cmhjRKqIIx8i6tKF12EneuWeLXOpQbdImlP3_7r9BXDo1RhW6NPKQAEJZQP5Zt1176kh8cHtAFDe1EBdsrc_ZaAUTeCIo0VHh4Z-PP75HrMQV247qFJsaZUpmeJR7mwsZDMV0LjmUhsC11WI";

fn encode_b64u(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out: String = String::with_capacity((bytes.len() * 4).div_ceil(3));
    let mut idx: usize = 0;
    while idx + 3 <= bytes.len() {
        let n: u32 = ((u32::from(bytes[idx])) << 16)
            | ((u32::from(bytes[idx + 1])) << 8)
            | u32::from(bytes[idx + 2]);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push(TABLE[(n & 63) as usize] as char);
        idx += 3;
    }
    let rem: usize = bytes.len() - idx;
    if rem == 1 {
        let n: u32 = u32::from(bytes[idx]) << 16;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
    } else if rem == 2 {
        let n: u32 = (u32::from(bytes[idx]) << 16) | (u32::from(bytes[idx + 1]) << 8);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
    }
    out
}

fn sign_hs256(header_json: &str, payload_json: &str, secret: &[u8]) -> String {
    let h: String = encode_b64u(header_json.as_bytes());
    let p: String = encode_b64u(payload_json.as_bytes());
    let input: String = format!("{h}.{p}");
    let key: Key = Key::new(HMAC_SHA256, secret);
    let tag: Tag = sign(&key, input.as_bytes());
    let s: String = encode_b64u(tag.as_ref());
    format!("{input}.{s}")
}

fn sign_rsa(header_json: &str, payload_json: &str, pss: bool) -> String {
    let h: String = encode_b64u(header_json.as_bytes());
    let p: String = encode_b64u(payload_json.as_bytes());
    let input: String = format!("{h}.{p}");
    let pk8: Vec<u8> = decode_base64url_vec(TEST_RSA_PK8_B64U.as_bytes()).unwrap();
    let kp: RsaKeyPair = RsaKeyPair::from_pkcs8(&pk8).unwrap();
    let rng: SystemRandom = SystemRandom::new();
    let mut sig: Vec<u8> = vec![0u8; kp.public().modulus_len()];
    let pad: &dyn RsaEncoding = if pss {
        &RSA_PSS_SHA256
    } else {
        &RSA_PKCS1_SHA256
    };
    kp.sign(pad, &rng, input.as_bytes(), &mut sig).unwrap();
    let s: String = encode_b64u(&sig);
    format!("{input}.{s}")
}

fn make_es256_keypair_and_jwk(kid: &str) -> (EcdsaKeyPair, String) {
    let rng: SystemRandom = SystemRandom::new();
    let pk8: Document =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let kp: EcdsaKeyPair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pk8.as_ref(), &rng).unwrap();
    let pub_bytes: &[u8] = KeyPair::public_key(&kp).as_ref();
    let x_b64: String = encode_b64u(&pub_bytes[1..33]);
    let y_b64: String = encode_b64u(&pub_bytes[33..65]);
    let jwk: String = format!(
        "{{\"kty\":\"EC\",\"crv\":\"P-256\",\"kid\":\"{kid}\",\"use\":\"sig\",\"alg\":\"ES256\",\"x\":\"{x_b64}\",\"y\":\"{y_b64}\"}}"
    );
    (kp, jwk)
}

fn sign_es256(kp: &EcdsaKeyPair, header_json: &str, payload_json: &str) -> String {
    let h: String = encode_b64u(header_json.as_bytes());
    let p: String = encode_b64u(payload_json.as_bytes());
    let input: String = format!("{h}.{p}");
    let rng: SystemRandom = SystemRandom::new();
    let sig: Signature = kp.sign(&rng, input.as_bytes()).unwrap();
    let s: String = encode_b64u(sig.as_ref());
    format!("{input}.{s}")
}

fn make_ed25519_keypair_and_jwk(kid: &str) -> (Ed25519KeyPair, String) {
    let rng: SystemRandom = SystemRandom::new();
    let pk8: Document = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp: Ed25519KeyPair = Ed25519KeyPair::from_pkcs8(pk8.as_ref()).unwrap();
    let pub_bytes: &[u8] = KeyPair::public_key(&kp).as_ref();
    let x_b64: String = encode_b64u(pub_bytes);
    let jwk: String = format!(
        "{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"{kid}\",\"use\":\"sig\",\"alg\":\"EdDSA\",\"x\":\"{x_b64}\"}}"
    );
    (kp, jwk)
}

fn sign_ed25519(kp: &Ed25519KeyPair, header_json: &str, payload_json: &str) -> String {
    let h: String = encode_b64u(header_json.as_bytes());
    let p: String = encode_b64u(payload_json.as_bytes());
    let input: String = format!("{h}.{p}");
    let sig: Signature = kp.sign(input.as_bytes());
    let s: String = encode_b64u(sig.as_ref());
    format!("{input}.{s}")
}

fn set_req_hdr(ctx: &mut Context, name: &str, val: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(val.to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(name.to_owned(), dq);
}

fn make_ctx(method: Method, path: &str, version: HttpVersion) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_method(method);
    ctx.get_mut_request().set_path(path.to_owned());
    ctx.get_mut_request().set_version(version);
    ctx
}

#[test]
fn test_all_five_algorithms_and_rfc4231_hmac_vector() {
    let rfc_key: Key = Key::new(HMAC_SHA256, &[0x0bu8; 20]);
    let rfc_tag: Tag = sign(&rfc_key, b"Hi There");
    let expected_rfc_hex: &str = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
    let actual_hex: String = rfc_tag
        .as_ref()
        .iter()
        .map(|b: &u8| format!("{b:02x}"))
        .collect::<String>();
    assert_eq!(actual_hex, expected_rfc_hex);
    let secret: &[u8] = b"super-secret-hs256-key-for-testing-32b";
    let oct_jwk: String = format!(
        "{{\"kty\":\"oct\",\"kid\":\"k-oct\",\"use\":\"sig\",\"alg\":\"HS256\",\"k\":\"{}\"}}",
        encode_b64u(secret)
    );
    let rsa_jwk: String = format!(
        "{{\"kty\":\"RSA\",\"kid\":\"k-rsa\",\"use\":\"sig\",\"n\":\"{TEST_RSA_N_B64U}\",\"e\":\"{TEST_RSA_E_B64U}\"}}"
    );
    let (es_kp, es_jwk): (EcdsaKeyPair, String) = make_es256_keypair_and_jwk("k-ec");
    let (ed_kp, ed_jwk): (Ed25519KeyPair, String) = make_ed25519_keypair_and_jwk("k-ed");
    let enc_ignored_jwk: &str =
        "{\"kty\":\"oct\",\"kid\":\"k-enc\",\"use\":\"enc\",\"k\":\"AAAA\"}";
    let jwks: String =
        format!("{{\"keys\":[{oct_jwk},{rsa_jwk},{es_jwk},{ed_jwk},{enc_ignored_jwk}]}}");
    let cfg: JwksVerifierConfig = JwksVerifierConfig::default()
        .with_allowed_algorithms_mask(ALG_MASK_ALL)
        .with_allowed_issuer("https://idp.example.com")
        .with_allowed_audience("api-v1")
        .with_required_scope("read:items")
        .with_required_claim("tenant", "acme")
        .with_require_subject(true)
        .with_initial_jwks_json(jwks);
    let engine: JwksVerifierEngine = JwksVerifierEngine::compile(cfg).unwrap();
    let now: u64 = 1_750_000_000;
    let payload: String = format!(
        "{{\"iss\":\"https://idp.example.com\",\"aud\":[\"web\",\"api-v1\"],\"sub\":\"user-1\",\"jti\":\"jti-9\",\"exp\":{},\"nbf\":{},\"iat\":{},\"scope\":\"read:items write:items read:items\",\"scp\":[\"admin\",\"\"],\"tenant\":\"acme\",\"role_id\":42}}",
        now + 600,
        now - 10,
        now - 10
    );
    let tok_hs: String = sign_hs256("{\"alg\":\"HS256\",\"kid\":\"k-oct\"}", &payload, secret);
    let c_hs: JwksVerifiedClaims = engine.verify_token_at(&tok_hs, now).unwrap();
    assert_eq!(c_hs.get_algorithm(), Some(JwksAlgorithm::Hs256));
    assert_eq!(c_hs.get_kid(), "k-oct");
    assert_eq!(c_hs.try_get_subject().as_deref(), Some("user-1"));
    assert_eq!(
        c_hs.try_get_issuer().as_deref(),
        Some("https://idp.example.com")
    );
    assert_eq!(c_hs.try_get_jwt_id().as_deref(), Some("jti-9"));
    assert_eq!(c_hs.get_exp(), Some(now + 600));
    assert_eq!(c_hs.get_nbf(), Some(now - 10));
    assert_eq!(c_hs.get_iat(), Some(now - 10));
    assert!(c_hs.get_scopes().contains(&"read:items".to_owned()));
    assert!(c_hs.get_scopes().contains(&"admin".to_owned()));
    assert!(
        c_hs.get_custom_claims()
            .contains(&("role_id".to_owned(), "42".to_owned()))
    );
    assert!(!c_hs.get_cached_hit());
    let c_hs_cached: JwksVerifiedClaims = engine.verify_token_at(&tok_hs, now).unwrap();
    assert!(c_hs_cached.get_cached_hit());
    let tok_rs: String = sign_rsa("{\"alg\":\"RS256\",\"kid\":\"k-rsa\"}", &payload, false);
    assert_eq!(
        engine
            .verify_token_at(&tok_rs, now)
            .unwrap()
            .get_algorithm(),
        Some(JwksAlgorithm::Rs256)
    );
    let tok_ps: String = sign_rsa("{\"alg\":\"PS256\",\"kid\":\"k-rsa\"}", &payload, true);
    assert_eq!(
        engine
            .verify_token_at(&tok_ps, now)
            .unwrap()
            .get_algorithm(),
        Some(JwksAlgorithm::Ps256)
    );
    let tok_es: String = sign_es256(&es_kp, "{\"alg\":\"ES256\",\"kid\":\"k-ec\"}", &payload);
    assert_eq!(
        engine
            .verify_token_at(&tok_es, now)
            .unwrap()
            .get_algorithm(),
        Some(JwksAlgorithm::Es256)
    );
    let tok_ed: String = sign_ed25519(&ed_kp, "{\"alg\":\"EdDSA\",\"kid\":\"k-ed\"}", &payload);
    assert_eq!(
        engine
            .verify_token_at(&tok_ed, now)
            .unwrap()
            .get_algorithm(),
        Some(JwksAlgorithm::EdDsa)
    );
    assert_eq!(JwksAlgorithm::Hs256.as_str(), "HS256");
    assert_eq!(JwksAlgorithm::Rs256.as_str(), "RS256");
    assert_eq!(JwksAlgorithm::Ps256.as_str(), "PS256");
    assert_eq!(JwksAlgorithm::Es256.as_str(), "ES256");
    assert_eq!(JwksAlgorithm::EdDsa.as_str(), "EdDSA");
    assert_eq!(JwksAlgorithm::parse("UNKNOWN"), None);
    let dbg: String = format!("{engine:?}");
    assert!(dbg.contains("JwksVerifierEngine"));
}

#[test]
fn test_security_guards_claims_and_errors() {
    let secret: &[u8] = b"hs256-security-guard-key-00001";
    let oct_jwk: String = format!(
        "{{\"kty\":\"oct\",\"kid\":\"k-oct\",\"k\":\"{}\"}}",
        encode_b64u(secret)
    );
    let rsa_jwk: String = format!(
        "{{\"kty\":\"RSA\",\"kid\":\"k-rsa\",\"alg\":\"RS256\",\"n\":\"{TEST_RSA_N_B64U}\",\"e\":\"{TEST_RSA_E_B64U}\"}}"
    );
    let (es_kp, es_jwk): (EcdsaKeyPair, String) = make_es256_keypair_and_jwk("k-ec");
    let jwks: String = format!("{{\"keys\":[{oct_jwk},{rsa_jwk},{es_jwk}]}}");
    let cfg: JwksVerifierConfig = JwksVerifierConfig::default()
        .with_allowed_algorithms_mask(ALG_MASK_ALL)
        .with_allowed_issuer("https://auth.test")
        .with_allowed_audience("svc")
        .with_required_scope("orders:write")
        .with_required_claim("env", "prod")
        .with_require_exp(true)
        .with_require_subject(true)
        .with_require_kid(true)
        .with_clock_skew_secs(10)
        .with_max_token_age_secs(300)
        .with_max_token_bytes(2048)
        .with_initial_jwks_json(jwks);
    let engine: JwksVerifierEngine = JwksVerifierEngine::compile(cfg).unwrap();
    let now: u64 = 1_750_000_000;
    assert_eq!(
        engine.verify_token_at("", now),
        Err(JwksRejectReason::MalformedToken)
    );
    let oversized: String = "a".repeat(2049);
    assert_eq!(
        engine.verify_token_at(&oversized, now),
        Err(JwksRejectReason::MalformedToken)
    );
    assert_eq!(
        engine.verify_token_at("no-dots-here", now),
        Err(JwksRejectReason::MalformedToken)
    );
    assert_eq!(
        engine.verify_token_at(".a.b", now),
        Err(JwksRejectReason::MalformedToken)
    );
    assert_eq!(
        engine.verify_token_at("a..b", now),
        Err(JwksRejectReason::MalformedToken)
    );
    assert_eq!(
        engine.verify_token_at("a.b.", now),
        Err(JwksRejectReason::MalformedToken)
    );
    assert_eq!(
        engine.verify_token_at("a.b.c.d", now),
        Err(JwksRejectReason::MalformedToken)
    );
    assert_eq!(
        engine.verify_token_at("!!!.bbb.ccc", now),
        Err(JwksRejectReason::MalformedToken)
    );
    let bad_hdr_json: String = format!(
        "{}.{}.{}",
        encode_b64u(b"not-json"),
        encode_b64u(b"{}"),
        encode_b64u(b"sig")
    );
    assert_eq!(
        engine.verify_token_at(&bad_hdr_json, now),
        Err(JwksRejectReason::MalformedToken)
    );
    let arr_hdr: String = format!(
        "{}.{}.{}",
        encode_b64u(b"[]"),
        encode_b64u(b"{}"),
        encode_b64u(b"sig")
    );
    assert_eq!(
        engine.verify_token_at(&arr_hdr, now),
        Err(JwksRejectReason::MalformedToken)
    );
    let no_alg_hdr: String = format!(
        "{}.{}.{}",
        encode_b64u(b"{\"kid\":\"k-oct\"}"),
        encode_b64u(b"{}"),
        encode_b64u(b"sig")
    );
    assert_eq!(
        engine.verify_token_at(&no_alg_hdr, now),
        Err(JwksRejectReason::MalformedToken)
    );
    let alg_none: String = format!(
        "{}.{}.{}",
        encode_b64u(b"{\"alg\":\"None\",\"kid\":\"k-oct\"}"),
        encode_b64u(b"{}"),
        encode_b64u(b"sig")
    );
    assert_eq!(
        engine.verify_token_at(&alg_none, now),
        Err(JwksRejectReason::AlgNoneForbidden)
    );
    let alg_unknown: String = format!(
        "{}.{}.{}",
        encode_b64u(b"{\"alg\":\"HS512\",\"kid\":\"k-oct\"}"),
        encode_b64u(b"{}"),
        encode_b64u(b"sig")
    );
    assert_eq!(
        engine.verify_token_at(&alg_unknown, now),
        Err(JwksRejectReason::AlgorithmNotAllowed)
    );
    let no_kid_tok: String = sign_hs256("{\"alg\":\"HS256\"}", "{}", secret);
    assert_eq!(
        engine.verify_token_at(&no_kid_tok, now),
        Err(JwksRejectReason::MissingKid)
    );
    let unknown_kid: String = sign_hs256("{\"alg\":\"HS256\",\"kid\":\"missing\"}", "{}", secret);
    assert_eq!(
        engine.verify_token_at(&unknown_kid, now),
        Err(JwksRejectReason::UnknownKid)
    );
    let confusion_rsa_hs: String =
        sign_hs256("{\"alg\":\"HS256\",\"kid\":\"k-rsa\"}", "{}", secret);
    assert_eq!(
        engine.verify_token_at(&confusion_rsa_hs, now),
        Err(JwksRejectReason::AlgorithmConfusion)
    );
    let confusion_ec_hs: String = sign_hs256("{\"alg\":\"HS256\",\"kid\":\"k-ec\"}", "{}", secret);
    assert_eq!(
        engine.verify_token_at(&confusion_ec_hs, now),
        Err(JwksRejectReason::AlgorithmConfusion)
    );
    let confusion_oct_es: String =
        sign_es256(&es_kp, "{\"alg\":\"ES256\",\"kid\":\"k-oct\"}", "{}");
    assert_eq!(
        engine.verify_token_at(&confusion_oct_es, now),
        Err(JwksRejectReason::AlgorithmConfusion)
    );
    let bad_sig_b64: String = format!(
        "{}.{}.!!",
        encode_b64u(b"{\"alg\":\"HS256\",\"kid\":\"k-oct\"}"),
        encode_b64u(b"{}")
    );
    assert_eq!(
        engine.verify_token_at(&bad_sig_b64, now),
        Err(JwksRejectReason::MalformedToken)
    );
    let wrong_sig: String = sign_hs256(
        "{\"alg\":\"HS256\",\"kid\":\"k-oct\"}",
        "{}",
        b"wrong-secret",
    );
    assert_eq!(
        engine.verify_token_at(&wrong_sig, now),
        Err(JwksRejectReason::InvalidSignature)
    );
    let bad_rsa_sig: String = format!(
        "{}.{}.{}",
        encode_b64u(b"{\"alg\":\"RS256\",\"kid\":\"k-rsa\"}"),
        encode_b64u(b"{}"),
        encode_b64u(&[0u8; 256])
    );
    assert_eq!(
        engine.verify_token_at(&bad_rsa_sig, now),
        Err(JwksRejectReason::InvalidSignature)
    );
    let bad_payload_b64: String = {
        let h: String = encode_b64u(b"{\"alg\":\"HS256\",\"kid\":\"k-oct\"}");
        let input: String = format!("{h}.!!!");
        let tag: Tag = sign(&Key::new(HMAC_SHA256, secret), input.as_bytes());
        format!("{input}.{}", encode_b64u(tag.as_ref()))
    };
    assert_eq!(
        engine.verify_token_at(&bad_payload_b64, now),
        Err(JwksRejectReason::MalformedToken)
    );
    let bad_payload_json: String =
        sign_hs256("{\"alg\":\"HS256\",\"kid\":\"k-oct\"}", "not-json", secret);
    assert_eq!(
        engine.verify_token_at(&bad_payload_json, now),
        Err(JwksRejectReason::MalformedToken)
    );
    let arr_payload: String = sign_hs256("{\"alg\":\"HS256\",\"kid\":\"k-oct\"}", "[]", secret);
    assert_eq!(
        engine.verify_token_at(&arr_payload, now),
        Err(JwksRejectReason::MalformedToken)
    );
    let bad_exp_type: String = sign_hs256(
        "{\"alg\":\"HS256\",\"kid\":\"k-oct\"}",
        "{\"exp\":\"bad\"}",
        secret,
    );
    assert_eq!(
        engine.verify_token_at(&bad_exp_type, now),
        Err(JwksRejectReason::MalformedToken)
    );
    let missing_exp: String = sign_hs256("{\"alg\":\"HS256\",\"kid\":\"k-oct\"}", "{}", secret);
    assert_eq!(
        engine.verify_token_at(&missing_exp, now),
        Err(JwksRejectReason::TokenExpired)
    );
    let expired: String = sign_hs256(
        "{\"alg\":\"HS256\",\"kid\":\"k-oct\"}",
        &format!("{{\"exp\":{}}}", now - 20),
        secret,
    );
    assert_eq!(
        engine.verify_token_at(&expired, now),
        Err(JwksRejectReason::TokenExpired)
    );
    let bad_nbf_type: String = sign_hs256(
        "{\"alg\":\"HS256\",\"kid\":\"k-oct\"}",
        &format!("{{\"exp\":{},\"nbf\":\"x\"}}", now + 60),
        secret,
    );
    assert_eq!(
        engine.verify_token_at(&bad_nbf_type, now),
        Err(JwksRejectReason::MalformedToken)
    );
    let future_nbf: String = sign_hs256(
        "{\"alg\":\"HS256\",\"kid\":\"k-oct\"}",
        &format!("{{\"exp\":{},\"nbf\":{}}}", now + 60, now + 30),
        secret,
    );
    assert_eq!(
        engine.verify_token_at(&future_nbf, now),
        Err(JwksRejectReason::TokenNotYetValid)
    );
    let bad_iat_type: String = sign_hs256(
        "{\"alg\":\"HS256\",\"kid\":\"k-oct\"}",
        &format!("{{\"exp\":{},\"iat\":\"x\"}}", now + 60),
        secret,
    );
    assert_eq!(
        engine.verify_token_at(&bad_iat_type, now),
        Err(JwksRejectReason::MalformedToken)
    );
    let future_iat: String = sign_hs256(
        "{\"alg\":\"HS256\",\"kid\":\"k-oct\"}",
        &format!("{{\"exp\":{},\"iat\":{}}}", now + 60, now + 30),
        secret,
    );
    assert_eq!(
        engine.verify_token_at(&future_iat, now),
        Err(JwksRejectReason::TokenNotYetValid)
    );
    let too_old_iat: String = sign_hs256(
        "{\"alg\":\"HS256\",\"kid\":\"k-oct\"}",
        &format!("{{\"exp\":{},\"iat\":{}}}", now + 60, now - 400),
        secret,
    );
    assert_eq!(
        engine.verify_token_at(&too_old_iat, now),
        Err(JwksRejectReason::TokenExpired)
    );
    let missing_iss: String = sign_hs256(
        "{\"alg\":\"HS256\",\"kid\":\"k-oct\"}",
        &format!("{{\"exp\":{}}}", now + 60),
        secret,
    );
    assert_eq!(
        engine.verify_token_at(&missing_iss, now),
        Err(JwksRejectReason::InvalidIssuer)
    );
    let wrong_iss: String = sign_hs256(
        "{\"alg\":\"HS256\",\"kid\":\"k-oct\"}",
        &format!("{{\"exp\":{},\"iss\":\"https://evil.test\"}}", now + 60),
        secret,
    );
    assert_eq!(
        engine.verify_token_at(&wrong_iss, now),
        Err(JwksRejectReason::InvalidIssuer)
    );
    let bad_aud_type: String = sign_hs256(
        "{\"alg\":\"HS256\",\"kid\":\"k-oct\"}",
        &format!(
            "{{\"exp\":{},\"iss\":\"https://auth.test\",\"aud\":123}}",
            now + 60
        ),
        secret,
    );
    assert_eq!(
        engine.verify_token_at(&bad_aud_type, now),
        Err(JwksRejectReason::MalformedToken)
    );
    let wrong_aud: String = sign_hs256(
        "{\"alg\":\"HS256\",\"kid\":\"k-oct\"}",
        &format!(
            "{{\"exp\":{},\"iss\":\"https://auth.test\",\"aud\":\"other\"}}",
            now + 60
        ),
        secret,
    );
    assert_eq!(
        engine.verify_token_at(&wrong_aud, now),
        Err(JwksRejectReason::InvalidAudience)
    );
    let missing_sub: String = sign_hs256(
        "{\"alg\":\"HS256\",\"kid\":\"k-oct\"}",
        &format!(
            "{{\"exp\":{},\"iss\":\"https://auth.test\",\"aud\":\"svc\",\"sub\":\"  \"}}",
            now + 60
        ),
        secret,
    );
    assert_eq!(
        engine.verify_token_at(&missing_sub, now),
        Err(JwksRejectReason::MissingSubject)
    );
    let missing_scope: String = sign_hs256(
        "{\"alg\":\"HS256\",\"kid\":\"k-oct\"}",
        &format!(
            "{{\"exp\":{},\"iss\":\"https://auth.test\",\"aud\":\"svc\",\"sub\":\"u1\",\"scope\":\"read\"}}",
            now + 60
        ),
        secret,
    );
    assert_eq!(
        engine.verify_token_at(&missing_scope, now),
        Err(JwksRejectReason::MissingScope)
    );
    let missing_claim: String = sign_hs256(
        "{\"alg\":\"HS256\",\"kid\":\"k-oct\"}",
        &format!(
            "{{\"exp\":{},\"iss\":\"https://auth.test\",\"aud\":\"svc\",\"sub\":\"u1\",\"scope\":\"orders:write\"}}",
            now + 60
        ),
        secret,
    );
    assert_eq!(
        engine.verify_token_at(&missing_claim, now),
        Err(JwksRejectReason::MissingRequiredClaim)
    );
    let wrong_claim: String = sign_hs256(
        "{\"alg\":\"HS256\",\"kid\":\"k-oct\"}",
        &format!(
            "{{\"exp\":{},\"iss\":\"https://auth.test\",\"aud\":\"svc\",\"sub\":\"u1\",\"scope\":\"orders:write\",\"env\":\"staging\"}}",
            now + 60
        ),
        secret,
    );
    assert_eq!(
        engine.verify_token_at(&wrong_claim, now),
        Err(JwksRejectReason::MissingRequiredClaim)
    );
    let narrow_alg: JwksVerifierEngine = JwksVerifierEngine::compile(
        JwksVerifierConfig::from_preset(JwksVerifierPreset::StrictApi),
    )
    .unwrap();
    let hs_disallowed: String = sign_hs256("{\"alg\":\"HS256\",\"kid\":\"k-oct\"}", "{}", secret);
    assert_eq!(
        narrow_alg.verify_token_at(&hs_disallowed, now),
        Err(JwksRejectReason::AlgorithmNotAllowed)
    );
}

#[test]
fn test_key_rotation_grace_window_and_missing_kid_fallback() {
    let sec1: &[u8] = b"rotation-key-one-secret-bytes-1";
    let sec2: &[u8] = b"rotation-key-two-secret-bytes-2";
    let jwks1: String = format!(
        "{{\"keys\":[{{\"kty\":\"oct\",\"kid\":\"k1\",\"k\":\"{}\"}}]}}",
        encode_b64u(sec1)
    );
    let jwks2: String = format!(
        "{{\"keys\":[{{\"kty\":\"oct\",\"kid\":\"k2\",\"k\":\"{}\"}}]}}",
        encode_b64u(sec2)
    );
    let cfg: JwksVerifierConfig = JwksVerifierConfig::default()
        .with_allowed_algorithms_mask(ALG_BIT_HS256)
        .with_require_kid(false)
        .with_require_exp(false)
        .with_rotation_grace_secs(120)
        .with_token_cache_ttl_secs(60)
        .with_token_cache_max_entries(64)
        .with_initial_jwks_json(&jwks1);
    let engine: JwksVerifierEngine = JwksVerifierEngine::compile(cfg).unwrap();
    let now: u64 = 1_750_000_000;
    let tok_no_kid: String = sign_hs256("{\"alg\":\"HS256\"}", "{\"sub\":\"u1\"}", sec1);
    let c_no_kid: JwksVerifiedClaims = engine.verify_token_at(&tok_no_kid, now).unwrap();
    assert_eq!(c_no_kid.get_kid(), "k1");
    let tok_k1: String = sign_hs256(
        "{\"alg\":\"HS256\",\"kid\":\"k1\"}",
        "{\"sub\":\"u1\"}",
        sec1,
    );
    let _: JwksVerifiedClaims = engine.verify_token_at(&tok_k1, now).unwrap();
    engine.clear_token_cache();
    assert_eq!(engine.rotate_jwks_json_at(&jwks2, now).unwrap(), 1);
    let snap_mid: JwksVerifierMetricsSnapshot = engine.metrics();
    assert_eq!(snap_mid.get_active_keys(), 1);
    assert_eq!(snap_mid.get_retired_keys(), 1);
    let c_grace: JwksVerifiedClaims = engine.verify_token_at(&tok_k1, now + 60).unwrap();
    assert!(c_grace.get_grace_key_used());
    assert_eq!(
        engine.verify_token_at(&tok_no_kid, now + 60),
        Err(JwksRejectReason::MissingKid)
    );
    assert_eq!(
        engine.verify_token_at(&tok_k1, now + 200),
        Err(JwksRejectReason::KeyRetired)
    );
    assert_eq!(engine.rotate_jwks_json_at(&jwks2, now + 50).unwrap(), 1);
    assert_eq!(engine.rotate_jwks_json_at(&jwks2, now + 200).unwrap(), 1);
    assert_eq!(engine.metrics().get_retired_keys(), 0);
    assert!(engine.retire_key_at("k2", now + 200));
    assert!(engine.retire_key_at("k2", now + 210));
    assert!(!engine.retire_key_at("does-not-exist", now + 210));
    assert_eq!(engine.purge_expired_keys_at(now + 250), 0);
    assert_eq!(engine.purge_expired_keys_at(now + 400), 1);
    assert_eq!(
        engine.verify_token_at(&tok_no_kid, now + 400),
        Err(JwksRejectReason::UnknownKid)
    );
    let zero_grace: JwksVerifierEngine = JwksVerifierEngine::compile(
        JwksVerifierConfig::default()
            .with_allowed_algorithms_mask(ALG_BIT_HS256)
            .with_require_exp(false)
            .with_rotation_grace_secs(0)
            .with_token_cache_ttl_secs(60)
            .with_initial_jwks_json(&jwks1),
    )
    .unwrap();
    let _: JwksVerifiedClaims = zero_grace.verify_token_at(&tok_k1, now).unwrap();
    assert!(zero_grace.retire_key_at("k1", now));
    assert_eq!(zero_grace.metrics().get_cached_tokens(), 0);
    let _: usize = zero_grace.load_jwks_json(&jwks1).unwrap();
    let _: JwksVerifiedClaims = zero_grace.verify_token_at(&tok_k1, now).unwrap();
    assert_eq!(zero_grace.rotate_jwks_json(&jwks2).unwrap(), 1);
    assert_eq!(zero_grace.metrics().get_cached_tokens(), 0);
}

#[test]
fn test_presets_extraction_bypass_keepalive_and_monitor_mode() {
    let _: JwksVerifierEngine =
        JwksVerifierEngine::from_preset(JwksVerifierPreset::StrictApi).unwrap();
    let _: JwksVerifierEngine =
        JwksVerifierEngine::from_preset(JwksVerifierPreset::Oauth2Oidc).unwrap();
    let _: JwksVerifierEngine =
        JwksVerifierEngine::from_preset(JwksVerifierPreset::ServiceMesh).unwrap();
    let _: JwksVerifierEngine =
        JwksVerifierEngine::from_preset(JwksVerifierPreset::MultiTenant).unwrap();
    let _: JwksVerifierEngine =
        JwksVerifierEngine::from_preset(JwksVerifierPreset::MonitorAudit).unwrap();
    let secret: &[u8] = b"extraction-and-bypass-secret-01";
    let jwks: String = format!(
        "{{\"keys\":[{{\"kty\":\"oct\",\"kid\":\"k1\",\"k\":\"{}\"}}]}}",
        encode_b64u(secret)
    );
    let mut cfg: JwksVerifierConfig = JwksVerifierConfig::default()
        .with_allowed_algorithms_mask(ALG_BIT_HS256)
        .with_require_exp(false)
        .with_custom_token_header("X-Custom-Jwt")
        .with_token_cookie_name("session_jwt")
        .with_bypass_path("/")
        .with_bypass_path("/healthz")
        .with_bypass_prefix("/public")
        .with_bypass_methods_mask(METHOD_BIT_OPTIONS)
        .with_emit_www_authenticate(true)
        .with_www_authenticate_realm("enterprise")
        .with_emit_diagnostic_headers(true)
        .with_token_cache_ttl_secs(60)
        .with_token_cache_max_entries(64)
        .with_initial_jwks_json(&jwks);
    let engine: JwksVerifierEngine = JwksVerifierEngine::compile(cfg.clone()).unwrap();
    let tok: String = sign_hs256(
        "{\"alg\":\"HS256\",\"kid\":\"k1\"}",
        "{\"sub\":\"alice\"}",
        secret,
    );
    let mut ctx: Context = make_ctx(Method::Get, "/api/orders", HttpVersion::Http1_1);
    ctx.set_attribute("unrelated_first", 1usize);
    set_req_hdr(&mut ctx, "Authorization", &format!("Bearer {tok}"));
    let s1: JwksVerifySummary = engine.evaluate_request(&mut ctx);
    assert_eq!(s1.get_outcome(), JwksVerifyOutcome::Verified);
    assert_eq!(
        JwksVerifierPlugin::get_claims(&ctx)
            .unwrap()
            .try_get_subject()
            .as_deref(),
        Some("alice")
    );
    assert_eq!(
        JwksVerifierPlugin::get_summary(&ctx).unwrap().get_outcome(),
        JwksVerifyOutcome::Verified
    );
    engine.apply_response(&mut ctx);
    assert_eq!(
        ctx.get_response()
            .get_headers()
            .get(HEADER_X_JWKS_STATUS)
            .unwrap()
            .front()
            .map(String::as_str),
        Some(DIAG_STATUS_VERIFIED)
    );
    assert_eq!(
        ctx.get_response()
            .get_headers()
            .get(HEADER_X_JWKS_KID)
            .unwrap()
            .front()
            .map(String::as_str),
        Some("k1")
    );
    let s2: JwksVerifySummary = engine.evaluate_request(&mut ctx);
    assert_eq!(s2.get_outcome(), JwksVerifyOutcome::VerifiedCached);
    engine.apply_response(&mut ctx);
    assert_eq!(
        ctx.get_response()
            .get_headers()
            .get(HEADER_X_JWKS_STATUS)
            .unwrap()
            .front()
            .map(String::as_str),
        Some(DIAG_STATUS_CACHED)
    );
    let mut ctx_custom: Context = make_ctx(Method::Post, "/api/orders", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx_custom, "x-custom-jwt", &tok);
    assert_eq!(
        engine.evaluate_request(&mut ctx_custom).get_outcome(),
        JwksVerifyOutcome::VerifiedCached
    );
    let mut ctx_cookie: Context = make_ctx(Method::Put, "/api/orders", HttpVersion::Http1_1);
    set_req_hdr(
        &mut ctx_cookie,
        "Cookie",
        &format!("theme=dark; session_jwt={tok}; lang=en"),
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_cookie).get_outcome(),
        JwksVerifyOutcome::VerifiedCached
    );
    let mut ctx_bp_root: Context = make_ctx(Method::Get, "/", HttpVersion::Http1_1);
    assert_eq!(
        engine.evaluate_request(&mut ctx_bp_root).get_outcome(),
        JwksVerifyOutcome::Bypassed
    );
    let mut ctx_bp_exact: Context = make_ctx(Method::Get, "/healthz", HttpVersion::Http1_1);
    assert_eq!(
        engine.evaluate_request(&mut ctx_bp_exact).get_outcome(),
        JwksVerifyOutcome::Bypassed
    );
    let mut ctx_bp_prefix: Context = make_ctx(Method::Get, "/public/docs", HttpVersion::Http1_1);
    assert_eq!(
        engine.evaluate_request(&mut ctx_bp_prefix).get_outcome(),
        JwksVerifyOutcome::Bypassed
    );
    let mut ctx_bp_method: Context = make_ctx(Method::Options, "/api/orders", HttpVersion::Http1_1);
    assert_eq!(
        engine.evaluate_request(&mut ctx_bp_method).get_outcome(),
        JwksVerifyOutcome::Bypassed
    );
    let mut ctx_bp_manual: Context = make_ctx(Method::Delete, "/api/orders", HttpVersion::Http1_1);
    JwksVerifierPlugin::bypass_request(&mut ctx_bp_manual);
    assert_eq!(
        engine.evaluate_request(&mut ctx_bp_manual).get_outcome(),
        JwksVerifyOutcome::Bypassed
    );
    let mut ctx_miss: Context = make_ctx(Method::Head, "/api/orders", HttpVersion::Http2);
    let s_miss: JwksVerifySummary = engine.evaluate_request(&mut ctx_miss);
    assert_eq!(s_miss.get_outcome(), JwksVerifyOutcome::Rejected);
    assert_eq!(s_miss.get_status_code(), Some(401));
    assert!(ctx_miss.get_response().get_body().is_empty());
    let mut ctx_403: Context = make_ctx(Method::Get, "/api/orders", HttpVersion::Http2);
    set_req_hdr(&mut ctx_403, "Authorization", &format!("Bearer {tok}"));
    let scope_engine: JwksVerifierEngine =
        JwksVerifierEngine::compile(cfg.clone().with_required_scope("missing:scope")).unwrap();
    let s_403: JwksVerifySummary = scope_engine.evaluate_request(&mut ctx_403);
    assert_eq!(s_403.get_status_code(), Some(403));
    assert_eq!(ctx_403.get_response().get_status_code(), 403);
    let monitor_engine: JwksVerifierEngine =
        JwksVerifierEngine::compile(cfg.clone().with_monitor_only(true)).unwrap();
    let mut ctx_mon: Context = make_ctx(Method::Patch, "/api/orders", HttpVersion::Http1_1);
    let s_mon: JwksVerifySummary = monitor_engine.evaluate_request(&mut ctx_mon);
    assert_eq!(s_mon.get_outcome(), JwksVerifyOutcome::MonitorOnlyRejected);
    assert!(s_mon.get_monitor_only());
    monitor_engine.apply_response(&mut ctx_mon);
    assert_eq!(
        ctx_mon
            .get_response()
            .get_headers()
            .get(HEADER_X_JWKS_STATUS)
            .unwrap()
            .front()
            .map(String::as_str),
        Some(DIAG_STATUS_MONITOR_REJECTED)
    );
    let disabled_engine: JwksVerifierEngine =
        JwksVerifierEngine::compile(cfg.clone().with_enabled(false)).unwrap();
    let mut ctx_dis: Context = make_ctx(Method::Get, "/api/orders", HttpVersion::Http1_1);
    assert_eq!(
        disabled_engine.evaluate_request(&mut ctx_dis).get_outcome(),
        JwksVerifyOutcome::Bypassed
    );
    disabled_engine.apply_response(&mut ctx_dis);
    for idx in 0..10usize {
        cfg = cfg.with_bypass_path(format!("/bp-{idx}"));
    }
    let set_engine: JwksVerifierEngine = JwksVerifierEngine::compile(cfg).unwrap();
    let mut ctx_set_hit: Context = make_ctx(Method::Get, "/bp-5", HttpVersion::Http1_1);
    assert_eq!(
        set_engine.evaluate_request(&mut ctx_set_hit).get_outcome(),
        JwksVerifyOutcome::Bypassed
    );
    let metrics: JwksVerifierMetricsSnapshot = engine.metrics();
    assert!(metrics.get_total_requests() >= 8);
    assert!(metrics.get_verified_fresh() >= 1);
    assert!(metrics.get_verified_cached() >= 3);
    assert!(metrics.get_bypassed() >= 5);
    assert!(metrics.get_rejected_unauthorized() >= 1);
    assert!(metrics.get_diagnostic_headers_emitted() >= 2);
}

#[test]
fn test_config_validation_jwk_parsing_and_base64_edge_cases() {
    assert_eq!(
        JwksVerifierEngine::compile(JwksVerifierConfig::default().with_allowed_algorithms_mask(0))
            .unwrap_err(),
        JwksVerifierError::EmptyAlgorithmAllowlist
    );
    assert_eq!(
        JwksVerifierEngine::compile(JwksVerifierConfig::default().with_max_token_bytes(0))
            .unwrap_err(),
        JwksVerifierError::InvalidMaxTokenBytes
    );
    assert!(matches!(
        JwksVerifierEngine::compile(
            JwksVerifierConfig::default().with_www_authenticate_realm("bad realm")
        ),
        Err(JwksVerifierError::InvalidHeaderOrRealm(_))
    ));
    assert!(matches!(
        JwksVerifierEngine::compile(
            JwksVerifierConfig::default().with_custom_token_header("bad\r\nhdr")
        ),
        Err(JwksVerifierError::InvalidHeaderOrRealm(_))
    ));
    assert!(matches!(
        JwksVerifierEngine::compile(JwksVerifierConfig::default().with_token_cookie_name("a=b")),
        Err(JwksVerifierError::InvalidHeaderOrRealm(_))
    ));
    assert!(matches!(
        JwksVerifierEngine::compile(JwksVerifierConfig::default().with_bypass_path("no-slash")),
        Err(JwksVerifierError::InvalidBypassPath(_))
    ));
    assert!(matches!(
        JwksVerifierEngine::compile(JwksVerifierConfig::default().with_bypass_prefix("bad")),
        Err(JwksVerifierError::InvalidBypassPath(_))
    ));
    let bad_jwks_cases: [&str; 17] = [
        "not-json",
        "{}",
        "{\"keys\":[123]}",
        "{\"keys\":[{}]}",
        "{\"keys\":[{\"kty\":\"oct\",\"alg\":\"UNKNOWN\",\"k\":\"AAAA\"}]}",
        "{\"keys\":[{\"kty\":\"oct\"}]}",
        "{\"keys\":[{\"kty\":\"oct\",\"k\":\"\"}]}",
        "{\"keys\":[{\"kty\":\"oct\",\"alg\":\"RS256\",\"k\":\"AAAA\"}]}",
        "{\"keys\":[{\"kty\":\"RSA\",\"n\":\"AA\",\"e\":\"AQAB\"}]}",
        "{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"HS256\",\"n\":\"",
        "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-384\",\"x\":\"AA\",\"y\":\"AA\"}]}",
        "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"AA\",\"y\":\"AA\"}]}",
        "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed448\",\"x\":\"AA\"}]}",
        "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"AA\"}]}",
        "{\"keys\":[{\"kty\":\"UNKNOWN\"}]}",
        "{\"keys\":[{\"kty\":\"EC\"}]}",
        "{\"keys\":[{\"kty\":\"OKP\"}]}",
    ];
    for case in bad_jwks_cases {
        assert!(parse_jwks_json(case).is_err());
    }
    let rsa_bad_alg: String = format!(
        "{{\"keys\":[{{\"kty\":\"RSA\",\"alg\":\"HS256\",\"n\":\"{TEST_RSA_N_B64U}\",\"e\":\"{TEST_RSA_E_B64U}\"}}]}}"
    );
    assert!(parse_jwks_json(&rsa_bad_alg).is_err());
    assert!(decode_base64url_vec(b"a").is_none());
    assert!(decode_base64url_vec(b"AB").is_none());
    assert!(decode_base64url_vec(b"AAB").is_none());
    assert_eq!(decode_base64url_vec(b"YQ==").unwrap(), b"a");
    assert_eq!(decode_base64url_vec(b"YWI=").unwrap(), b"ab");
    assert_eq!(decode_base64url_vec(b"YWJj").unwrap(), b"abc");
    let big_input: Vec<u8> = vec![b'x'; STACK_JSON_B64_CAP + 64];
    let big_b64: String = encode_b64u(&big_input);
    let decoded_big: DecodedStackOrHeap = decode_base64url_auto(big_b64.as_bytes()).unwrap();
    assert_eq!(decoded_big.as_slice().len(), big_input.len());
    assert!(decode_base64url_auto(b"a").is_none());
    let big_bad_b64: String = "!".repeat(3000);
    assert!(decode_base64url_auto(big_bad_b64.as_bytes()).is_none());
    let errors: [JwksVerifierError; 7] = [
        JwksVerifierError::AlreadyInitialized,
        JwksVerifierError::EmptyAlgorithmAllowlist,
        JwksVerifierError::InvalidMaxTokenBytes,
        JwksVerifierError::InvalidHeaderOrRealm("x".to_owned()),
        JwksVerifierError::InvalidBypassPath("x".to_owned()),
        JwksVerifierError::InvalidJwksJson("x".to_owned()),
        JwksVerifierError::InvalidJwkMaterial("x".to_owned()),
    ];
    for err in errors {
        assert!(!err.to_string().is_empty());
    }
}

async fn make_test_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let accept_task: JoinHandle<(TcpStream, SocketAddr)> =
        spawn(async move { listener.accept().await.unwrap() });
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_task.await.unwrap();
    (
        Stream::new(server_tcp, RequestConfig::default(), false),
        client,
    )
}

#[tokio::test]
async fn test_server_hooks_and_wire_frames() {
    let (mut stream, mut client): (Stream, TcpStream) = make_test_stream_pair().await;
    let mut uninit_ctx: Context = make_ctx(Method::Get, "/protected", HttpVersion::Http1_1);
    assert!(!JwksVerifierPlugin::is_initialized());
    assert!(JwksVerifierPlugin::engine().is_none());
    assert!(JwksVerifierPlugin::metrics().is_none());
    assert_eq!(
        JwksVerifierRequestHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let req_hook_uninit: JwksVerifierRequestHook =
        JwksVerifierRequestHook::new(&mut stream, &mut uninit_ctx).await;
    assert_eq!(
        req_hook_uninit.handle(&mut stream, &mut uninit_ctx).await,
        Status::Continue
    );
    assert_eq!(
        JwksVerifierResponseHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let resp_hook_uninit: JwksVerifierResponseHook =
        JwksVerifierResponseHook::new(&mut stream, &mut uninit_ctx).await;
    assert_eq!(
        resp_hook_uninit.handle(&mut stream, &mut uninit_ctx).await,
        Status::Continue
    );
    let secret: &[u8] = b"global-hook-test-secret-bytes-9";
    let jwks: String = format!(
        "{{\"keys\":[{{\"kty\":\"oct\",\"kid\":\"k-global\",\"k\":\"{}\"}}]}}",
        encode_b64u(secret)
    );
    let cfg: JwksVerifierConfig = JwksVerifierConfig::default()
        .with_allowed_algorithms_mask(ALG_BIT_HS256)
        .with_require_exp(false)
        .with_emit_diagnostic_headers(true)
        .with_initial_jwks_json(&jwks);
    let _engine: JwksVerifierEngine = JwksVerifierPlugin::init(cfg).unwrap();
    assert!(JwksVerifierPlugin::is_initialized());
    assert!(JwksVerifierPlugin::engine().is_some());
    assert!(JwksVerifierPlugin::metrics().is_some());
    assert_eq!(
        JwksVerifierPlugin::init_preset(JwksVerifierPreset::StrictApi).unwrap_err(),
        JwksVerifierError::AlreadyInitialized
    );
    let mut ctx_h1_reject: Context = make_ctx(Method::Get, "/protected", HttpVersion::Http1_1);
    assert_eq!(
        JwksVerifierRequestHook::try_handle_sync(&mut stream, &mut ctx_h1_reject),
        None
    );
    let req_hook_reject: JwksVerifierRequestHook =
        JwksVerifierRequestHook::new(&mut stream, &mut ctx_h1_reject).await;
    assert_eq!(
        req_hook_reject
            .handle(&mut stream, &mut ctx_h1_reject)
            .await,
        Status::Reject
    );
    let mut ctx_h2_reject: Context = make_ctx(Method::Get, "/protected", HttpVersion::Http2);
    assert_eq!(
        JwksVerifierRequestHook::try_handle_sync(&mut stream, &mut ctx_h2_reject),
        Some(Status::Reject)
    );
    let tok: String = sign_hs256(
        "{\"alg\":\"HS256\",\"kid\":\"k-global\"}",
        "{\"sub\":\"bob\"}",
        secret,
    );
    let mut ctx_ok: Context = make_ctx(Method::Get, "/protected", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx_ok, "Authorization", &format!("Bearer {tok}"));
    assert_eq!(
        JwksVerifierRequestHook::try_handle_sync(&mut stream, &mut ctx_ok),
        Some(Status::Continue)
    );
    assert_eq!(
        JwksVerifierResponseHook::try_handle_sync(&mut stream, &mut ctx_ok),
        Some(Status::Continue)
    );
    let resp_hook_ok: JwksVerifierResponseHook =
        JwksVerifierResponseHook::new(&mut stream, &mut ctx_ok).await;
    assert_eq!(
        resp_hook_ok.handle(&mut stream, &mut ctx_ok).await,
        Status::Continue
    );
    let mut ctx_async_reject: Context = make_ctx(Method::Head, "/protected", HttpVersion::Http1_1);
    let req_hook_async: JwksVerifierRequestHook =
        JwksVerifierRequestHook::new(&mut stream, &mut ctx_async_reject).await;
    assert_eq!(
        req_hook_async
            .handle(&mut stream, &mut ctx_async_reject)
            .await,
        Status::Reject
    );
    let mut wire_buf: [u8; 512] = [0u8; 512];
    let n: usize = AsyncReadExt::read(&mut client, &mut wire_buf)
        .await
        .unwrap();
    let wire_str: &str = from_utf8(&wire_buf[..n]).unwrap();
    assert!(wire_str.starts_with("HTTP/1.1 401 Unauthorized\r\n"));
    assert!(wire_str.contains("www-authenticate: Bearer realm=\"api\""));

    let mut ctx_async_h2_reject: Context = make_ctx(Method::Get, "/protected", HttpVersion::Http2);
    let req_hook_h2_rej: JwksVerifierRequestHook =
        JwksVerifierRequestHook::new(&mut stream, &mut ctx_async_h2_reject).await;
    assert_eq!(
        req_hook_h2_rej
            .handle(&mut stream, &mut ctx_async_h2_reject)
            .await,
        Status::Reject
    );
    let mut ctx_async_ok: Context = make_ctx(Method::Get, "/protected", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx_async_ok, "Authorization", &format!("Bearer {tok}"));
    let req_hook_ok_async: JwksVerifierRequestHook =
        JwksVerifierRequestHook::new(&mut stream, &mut ctx_async_ok).await;
    assert_eq!(
        req_hook_ok_async
            .handle(&mut stream, &mut ctx_async_ok)
            .await,
        Status::Continue
    );
    assert!(
        JwksVerifierPlugin::init(JwksVerifierConfig::default().with_allowed_algorithms_mask(0))
            .is_err()
    );
}

#[test]
fn test_jwks_full_branch_and_edge_coverage() {
    assert_eq!(method_to_bit(&Method::Delete), METHOD_BIT_DELETE);
    assert_eq!(
        method_to_bit(&Method::Unknown("PROPFIND".to_owned())),
        METHOD_BIT_OTHER
    );
    assert!(has_invalid_header_bytes(b"bad\x01", false));
    assert!(has_invalid_header_bytes(b"bad\x7f", false));
    assert!(!has_invalid_header_bytes(b"ok \"\\", false));
    assert!(has_invalid_header_bytes(b"bad space", true));
    assert!(has_invalid_header_bytes(b"bad\"quote", true));
    assert!(has_invalid_header_bytes(b"bad\\slash", true));
    assert!(normalize_bypass_path("").is_err());
    assert!(normalize_bypass_path("no-slash").is_err());
    assert!(normalize_bypass_path("/bad space").is_err());
    assert!(!matches_segment_prefix("/a", "/api"));
    assert!(!matches_segment_prefix("/xyz", "/api"));
    assert!(!matches_segment_prefix("/apix", "/api"));
    assert!(matches_segment_prefix("/api", "/api"));
    assert!(matches_segment_prefix("/api/v1", "/api"));
    assert!(split_jwt_three_parts(b"only.two").is_none());
    let mut tiny_dst: [MaybeUninit<u8>; 1] = [const { MaybeUninit::uninit() }; 1];
    assert!(decode_base64url_into(b"a", &mut tiny_dst).is_none());
    assert!(decode_base64url_into(b"YWJj", &mut tiny_dst).is_none());
    let mut small_dst: [MaybeUninit<u8>; 8] = [const { MaybeUninit::uninit() }; 8];
    assert!(decode_base64url_into(b"!!!!", &mut small_dst).is_none());

    let mut rsa_n_256: Vec<u8> = vec![0x00, 0x41];
    rsa_n_256.resize(257, 0x55);
    let mut rsa_e_hi: Vec<u8> = vec![0x00, 0x81];
    rsa_e_hi.resize(131, 0x01);
    let der_256: Box<[u8]> = encode_rsa_public_key_der(&rsa_n_256, &rsa_e_hi).unwrap();
    assert!(!der_256.is_empty());
    assert!(encode_rsa_public_key_der(&[0x01; 16], &[0x01, 0x00, 0x01]).is_none());
    assert!(encode_rsa_public_key_der(&[0x01; 1025], &[0x01, 0x00, 0x01]).is_none());
    assert!(encode_rsa_public_key_der(&[0x01; 256], &[]).is_none());
    let huge_n: Vec<u8> = vec![0x81; 512];
    let huge_e: Vec<u8> = vec![0x81; 800];
    assert!(encode_rsa_public_key_der(&huge_n, &huge_e).is_none());

    let (_, ec_jwk_full): (EcdsaKeyPair, String) = make_es256_keypair_and_jwk("ec-a");
    let (_, ed_jwk_full): (Ed25519KeyPair, String) = make_ed25519_keypair_and_jwk("ed-a");
    let ec_no_alg: String = ec_jwk_full.replace("\"alg\":\"ES256\",", "");
    let ec_bad_alg: String = ec_jwk_full.replace("\"alg\":\"ES256\"", "\"alg\":\"HS256\"");
    let ed_no_alg: String = ed_jwk_full.replace("\"alg\":\"EdDSA\",", "");
    let ed_bad_alg: String = ed_jwk_full.replace("\"alg\":\"EdDSA\"", "\"alg\":\"HS256\"");
    assert_eq!(
        parse_jwks_json(&format!("{{\"keys\":[{ec_no_alg}]}}"))
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        parse_jwks_json(&format!("{{\"keys\":[{ed_no_alg}]}}"))
            .unwrap()
            .len(),
        1
    );
    assert!(parse_jwks_json(&format!("{{\"keys\":[{ec_bad_alg}]}}")).is_err());
    assert!(parse_jwks_json(&format!("{{\"keys\":[{ed_bad_alg}]}}")).is_err());
    let extra_bad_jwks: [&str; 10] = [
        "{\"keys\":[{\"kty\":\"RSA\",\"e\":\"AQAB\"}]}",
        "{\"keys\":[{\"kty\":\"RSA\",\"n\":\"AAAA\"}]}",
        "{\"keys\":[{\"kty\":\"RSA\",\"n\":\"!!!\",\"e\":\"AQAB\"}]}",
        "{\"keys\":[{\"kty\":\"RSA\",\"n\":\"AAAA\",\"e\":\"!!!\"}]}",
        "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\"y\":\"AA\"}]}",
        "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"AA\"}]}",
        "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"y\":\"!!!\"}]}",
        "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\"}]}",
        "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"!!!\"}]}",
        "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"!!!\",\"y\":\"AA\"}]}",
    ];
    for case in extra_bad_jwks {
        assert!(parse_jwks_json(case).is_err());
    }

    let mut hdrs: RequestHeaders = RequestHeaders::default();
    let _: Option<VecDeque<String>> =
        hdrs.insert("xxxxxxxxxxxxx".to_owned(), VecDeque::from(["0".to_owned()]));
    let _: Option<VecDeque<String>> =
        hdrs.insert("x-short".to_owned(), VecDeque::from(["0".to_owned()]));
    assert!(find_request_header_first(&hdrs, "authorization").is_none());
    hdrs.reserve(32);
    assert!(find_request_header_first(&hdrs, "authorization").is_none());
    let _: Option<VecDeque<String>> = hdrs.insert(
        "Authorization".to_owned(),
        VecDeque::from(["Bearer x".to_owned()]),
    );
    assert_eq!(
        find_request_header_first(&hdrs, "authorization"),
        Some("Bearer x")
    );
    let _: Option<VecDeque<String>> = hdrs.insert(
        "authorization".to_owned(),
        VecDeque::from(["Bearer y".to_owned()]),
    );
    assert_eq!(
        find_request_header_first(&hdrs, "authorization"),
        Some("Bearer y")
    );

    let mut cookie_hdrs: RequestHeaders = RequestHeaders::default();
    let _: Option<VecDeque<String>> =
        cookie_hdrs.insert("x-other".to_owned(), VecDeque::from(["1".to_owned()]));
    let _: Option<VecDeque<String>> =
        cookie_hdrs.insert("x-six1".to_owned(), VecDeque::from(["1".to_owned()]));
    let _: Option<VecDeque<String>> = cookie_hdrs.insert(
        "Cookie".to_owned(),
        VecDeque::from(["noeq; jwt=; other=1".to_owned()]),
    );
    assert!(extract_cookie_token(&cookie_hdrs, "jwt").is_none());

    let mut attrs: HashMap<String, ArcAnySendSync> = HashMap::new();
    let same_len_k: String = "x".repeat(ATTR_MAP_KEY_CLAIMS.len());
    let _: Option<ArcAnySendSync> = attrs.insert(same_len_k, Arc::new(1u8));
    assert!(find_attr_ref(&attrs, ATTR_MAP_KEY_CLAIMS).is_none());
    assert!(find_attr_mut(&mut attrs, ATTR_MAP_KEY_CLAIMS).is_none());
    attrs.reserve(32);
    assert!(find_attr_ref(&attrs, ATTR_MAP_KEY_CLAIMS).is_none());
    assert!(find_attr_mut(&mut attrs, ATTR_MAP_KEY_CLAIMS).is_none());

    let mut ctx_attr: Context = make_ctx(Method::Get, "/a", HttpVersion::Http1_1);
    let arc1: ArcAnySendSync = Arc::new(1u8);
    set_attr_reuse_arc(&mut ctx_attr, "arc_k", Arc::clone(&arc1));
    set_attr_reuse_arc(&mut ctx_attr, "arc_k", Arc::clone(&arc1));
    set_attr_reuse_arc(&mut ctx_attr, "arc_k", Arc::new(2u8));
    let mut sum_val: JwksVerifySummary = JwksVerifySummary::default();
    set_attr_reuse_typed(&mut ctx_attr, ATTR_MAP_KEY_SUMMARY, sum_val.clone());
    let held_sum: ArcAnySendSync =
        Arc::clone(ctx_attr.get_attributes().get(ATTR_MAP_KEY_SUMMARY).unwrap());
    sum_val.outcome = JwksVerifyOutcome::Verified;
    set_attr_reuse_typed(&mut ctx_attr, ATTR_MAP_KEY_SUMMARY, sum_val.clone());
    drop(held_sum);
    let _: Option<ArcAnySendSync> = ctx_attr
        .get_mut_attributes()
        .insert(ATTR_MAP_KEY_SUMMARY.to_owned(), Arc::new(99u8));
    set_attr_reuse_typed(&mut ctx_attr, ATTR_MAP_KEY_SUMMARY, sum_val);

    let claims_val: JwksVerifiedClaims = JwksVerifiedClaims::default();
    set_attr_reuse_typed(&mut ctx_attr, ATTR_MAP_KEY_CLAIMS, claims_val.clone());
    let held_clm: ArcAnySendSync =
        Arc::clone(ctx_attr.get_attributes().get(ATTR_MAP_KEY_CLAIMS).unwrap());
    set_attr_reuse_typed(&mut ctx_attr, ATTR_MAP_KEY_CLAIMS, claims_val.clone());
    drop(held_clm);
    let _: Option<ArcAnySendSync> = ctx_attr
        .get_mut_attributes()
        .insert(ATTR_MAP_KEY_CLAIMS.to_owned(), Arc::new(99u8));
    set_attr_reuse_typed(&mut ctx_attr, ATTR_MAP_KEY_CLAIMS, claims_val);

    let mut resp_h: ResponseHeaders = ResponseHeaders::default();
    let same_len_st: String = "x".repeat(HEADER_X_JWKS_STATUS.len());
    let _: Option<VecDeque<String>> = resp_h.insert(same_len_st, VecDeque::from(["0".to_owned()]));
    write_response_header_reuse(&mut resp_h, HEADER_X_JWKS_STATUS, "v1");
    resp_h.get_mut(HEADER_X_JWKS_STATUS).unwrap().clear();
    write_response_header_reuse(&mut resp_h, HEADER_X_JWKS_STATUS, "v2");
    resp_h.reserve(32);
    write_response_header_reuse(&mut resp_h, HEADER_X_JWKS_STATUS, "v3");

    assert_eq!(
        JwksVerifyOutcome::Bypassed.diagnostic_label(),
        DIAG_STATUS_BYPASSED
    );
    assert_eq!(
        JwksVerifyOutcome::VerifiedGraceKey.diagnostic_label(),
        DIAG_STATUS_GRACE
    );
    assert_eq!(
        JwksVerifyOutcome::Rejected.diagnostic_label(),
        DIAG_STATUS_REJECTED
    );

    let bad_cfgs: [JwksVerifierConfig; 7] = [
        JwksVerifierConfig::default().with_www_authenticate_realm(""),
        JwksVerifierConfig::default().with_www_authenticate_realm("bad realm"),
        JwksVerifierConfig::default().with_custom_token_header(""),
        JwksVerifierConfig::default().with_custom_token_header("bad header"),
        JwksVerifierConfig::default().with_token_cookie_name(""),
        JwksVerifierConfig::default().with_token_cookie_name("bad;cookie"),
        JwksVerifierConfig::default().with_token_cookie_name("bad cookie"),
    ];
    for cfg in bad_cfgs {
        assert!(JwksVerifierEngine::compile(cfg).is_err());
    }
    assert!(
        JwksVerifierEngine::compile(JwksVerifierConfig::default().with_initial_jwks_json("bad"))
            .is_err()
    );

    let secret: &[u8] = b"edge-test-hmac-secret-bytes-1234";
    let jwks: String = format!(
        "{{\"keys\":[{{\"kty\":\"oct\",\"kid\":\"k1\",\"k\":\"{}\"}}]}}",
        encode_b64u(secret)
    );
    let no_cache_eng: JwksVerifierEngine = JwksVerifierEngine::compile(
        JwksVerifierConfig::default()
            .with_allowed_algorithms_mask(ALG_BIT_HS256)
            .with_extract_bearer_header(false)
            .with_custom_token_header("x-jwt")
            .with_emit_www_authenticate(false)
            .with_emit_diagnostic_headers(false)
            .with_token_cache_ttl_secs(0)
            .with_token_cache_max_entries(0)
            .with_rotation_grace_secs(0)
            .with_max_token_age_secs(600)
            .with_require_kid(false)
            .with_bypass_methods_mask(0)
            .with_bypass_path("/")
            .with_bypass_path("/ping")
            .with_bypass_path("/healthz")
            .with_bypass_prefix("/pub")
            .with_bypass_prefix("/public/v2")
            .with_required_scope("read")
            .with_allowed_audience("api")
            .with_initial_jwks_json(&jwks),
    )
    .unwrap();
    assert!(no_cache_eng.load_jwks_json("bad").is_err());
    assert!(no_cache_eng.rotate_jwks_json_at("bad", 100).is_err());
    assert!(!no_cache_eng.retire_key_at("absent", 100));

    let tok_ok: String = sign_hs256(
        "{\"alg\":\"HS256\"}",
        "{\"sub\":\"u1\",\"aud\":[123,\"api\"],\"scp\":[999,\"read\",\"read\"],\"iat\":900,\"exp\":2000}",
        secret,
    );
    let claims_ok: JwksVerifiedClaims = no_cache_eng.verify_token_at(&tok_ok, 1000).unwrap();
    assert_eq!(claims_ok.try_get_subject().as_deref(), Some("u1"));
    let tok_now: String = sign_hs256(
        "{\"alg\":\"HS256\",\"kid\":\"k1\"}",
        &format!(
            "{{\"sub\":\"u1\",\"aud\":\"api\",\"scp\":[\"read\"],\"iat\":{},\"exp\":{}}}",
            current_unix_secs(),
            current_unix_secs() + 600
        ),
        secret,
    );
    assert!(no_cache_eng.verify_token(&tok_now).is_ok());

    let mut ctx_no_bearer: Context = make_ctx(Method::Get, "/data", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx_no_bearer, "x-jwt", "   ");
    assert_eq!(
        no_cache_eng
            .evaluate_request(&mut ctx_no_bearer)
            .get_outcome(),
        JwksVerifyOutcome::Rejected
    );
    no_cache_eng.apply_response(&mut ctx_no_bearer);

    let mut ctx_root_bp: Context = make_ctx(Method::Get, "/", HttpVersion::Http1_1);
    assert_eq!(
        no_cache_eng
            .evaluate_request(&mut ctx_root_bp)
            .get_outcome(),
        JwksVerifyOutcome::Bypassed
    );
    assert!(!no_cache_eng.inner.is_bypassed("a", &Method::Get));
    assert!(!no_cache_eng.inner.is_bypassed("/a", &Method::Get));
    assert!(
        !no_cache_eng
            .inner
            .is_bypassed("/very-long-exact-miss", &Method::Get)
    );
    let exact_small_only_eng: JwksVerifierEngine = JwksVerifierEngine::compile(
        JwksVerifierConfig::default()
            .with_allowed_algorithms_mask(ALG_BIT_HS256)
            .with_bypass_path("/ping")
            .with_token_cache_ttl_secs(60)
            .with_token_cache_max_entries(0),
    )
    .unwrap();
    assert!(
        exact_small_only_eng
            .inner
            .is_bypassed("/ping", &Method::Get)
    );
    exact_small_only_eng
        .inner
        .insert_token_cache(1, b"tok", &claims_ok, 1000);
    let mut ctx_exact_miss: Context = make_ctx(Method::Get, "/pinx", HttpVersion::Http1_1);
    assert_eq!(
        no_cache_eng
            .evaluate_request(&mut ctx_exact_miss)
            .get_outcome(),
        JwksVerifyOutcome::Rejected
    );
    let mut ctx_pref_hit: Context = make_ctx(Method::Get, "/pub/item", HttpVersion::Http1_1);
    assert_eq!(
        no_cache_eng
            .evaluate_request(&mut ctx_pref_hit)
            .get_outcome(),
        JwksVerifyOutcome::Bypassed
    );
    let mut ctx_pref_miss: Context = make_ctx(Method::Get, "/pubx/item", HttpVersion::Http1_1);
    assert_eq!(
        no_cache_eng
            .evaluate_request(&mut ctx_pref_miss)
            .get_outcome(),
        JwksVerifyOutcome::Rejected
    );

    let tok_missing_scope: String = sign_hs256(
        "{\"alg\":\"HS256\",\"kid\":\"k1\"}",
        "{\"sub\":\"u1\",\"aud\":\"api\",\"scp\":[\"other\"],\"iat\":900,\"exp\":2000}",
        secret,
    );
    let mut ctx_403_full: Context = make_ctx(Method::Get, "/data", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx_403_full, "x-jwt", &tok_missing_scope);
    let (_, w403_full): (JwksVerifySummary, Option<Arc<[u8]>>) =
        no_cache_eng.evaluate_request_internal(&mut ctx_403_full, true, 1000);
    assert!(w403_full.is_some());
    let mut ctx_403_head: Context = make_ctx(Method::Head, "/data", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx_403_head, "x-jwt", &tok_missing_scope);
    let (_, w403_head): (JwksVerifySummary, Option<Arc<[u8]>>) =
        no_cache_eng.evaluate_request_internal(&mut ctx_403_head, true, 1000);
    assert!(w403_head.is_some());

    let tok_bad_sig: String = sign_hs256(
        "{\"alg\":\"HS256\",\"kid\":\"k1\"}",
        "{\"sub\":\"u1\",\"aud\":\"api\",\"scp\":[\"read\"],\"iat\":900,\"exp\":2000}",
        b"wrong-secret-bytes-1234567890123",
    );
    let mut ctx_401_inv_full: Context = make_ctx(Method::Get, "/data", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx_401_inv_full, "x-jwt", &tok_bad_sig);
    let (_, w401_inv_full): (JwksVerifySummary, Option<Arc<[u8]>>) =
        no_cache_eng.evaluate_request_internal(&mut ctx_401_inv_full, true, 1000);
    assert!(w401_inv_full.is_some());
    let mut ctx_401_inv_head: Context = make_ctx(Method::Head, "/data", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx_401_inv_head, "x-jwt", &tok_bad_sig);
    let (_, w401_inv_head): (JwksVerifySummary, Option<Arc<[u8]>>) =
        no_cache_eng.evaluate_request_internal(&mut ctx_401_inv_head, true, 1000);
    assert!(w401_inv_head.is_some());
    let mut ctx_401_h2: Context = make_ctx(Method::Get, "/data", HttpVersion::Http2);
    set_req_hdr(&mut ctx_401_h2, "x-jwt", &tok_bad_sig);
    let (s_h2, w_h2): (JwksVerifySummary, Option<Arc<[u8]>>) =
        no_cache_eng.evaluate_request_internal(&mut ctx_401_h2, true, 1000);
    assert_eq!(s_h2.get_outcome(), JwksVerifyOutcome::Rejected);
    assert!(w_h2.is_none());

    let tok_alg_none: String = format!(
        "{}.{}.AAAA",
        encode_b64u(b"{\"alg\":\"none\",\"kid\":\"k1\"}"),
        encode_b64u(b"{\"sub\":\"u1\"}")
    );
    let mut ctx_none: Context = make_ctx(Method::Get, "/data", HttpVersion::Http2);
    set_req_hdr(&mut ctx_none, "x-jwt", &tok_alg_none);
    let _: (JwksVerifySummary, Option<Arc<[u8]>>) =
        no_cache_eng.evaluate_request_internal(&mut ctx_none, false, 1000);
    assert_eq!(no_cache_eng.metrics().get_alg_confusion_blocked(), 1);

    let root_prefix_eng: JwksVerifierEngine = JwksVerifierEngine::compile(
        JwksVerifierConfig::default()
            .with_allowed_algorithms_mask(ALG_BIT_HS256)
            .with_bypass_prefix("/")
            .with_emit_diagnostic_headers(true),
    )
    .unwrap();
    let mut ctx_rpref: Context = make_ctx(Method::Get, "/anything", HttpVersion::Http1_1);
    assert_eq!(
        root_prefix_eng
            .evaluate_request(&mut ctx_rpref)
            .get_outcome(),
        JwksVerifyOutcome::Bypassed
    );
    let mut ctx_no_sum_resp: Context = make_ctx(Method::Get, "/no-sum", HttpVersion::Http1_1);
    root_prefix_eng.apply_response(&mut ctx_no_sum_resp);

    let mut set_cfg: JwksVerifierConfig = JwksVerifierConfig::default()
        .with_allowed_algorithms_mask(ALG_BIT_HS256)
        .with_require_exp(false)
        .with_require_kid(false)
        .with_clock_skew_secs(0)
        .with_token_cache_ttl_secs(10)
        .with_token_cache_max_entries(1)
        .with_rotation_grace_secs(100)
        .with_emit_diagnostic_headers(true)
        .with_initial_jwks_json(&jwks);
    for idx in 0..10usize {
        set_cfg = set_cfg.with_bypass_path(format!("/bp{idx}"));
    }
    let set_eng: JwksVerifierEngine = JwksVerifierEngine::compile(set_cfg).unwrap();
    let mut ctx_set_hit: Context = make_ctx(Method::Get, "/bp5", HttpVersion::Http1_1);
    assert_eq!(
        set_eng.evaluate_request(&mut ctx_set_hit).get_outcome(),
        JwksVerifyOutcome::Bypassed
    );
    let mut ctx_set_miss: Context = make_ctx(Method::Get, "/bpX", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx_set_miss, "Authorization", "Bearer");
    assert_eq!(
        set_eng.evaluate_request(&mut ctx_set_miss).get_outcome(),
        JwksVerifyOutcome::Rejected
    );
    set_req_hdr(&mut ctx_set_miss, "Authorization", "Basic abcdef");
    assert_eq!(
        set_eng.evaluate_request(&mut ctx_set_miss).get_outcome(),
        JwksVerifyOutcome::Rejected
    );
    set_req_hdr(&mut ctx_set_miss, "Authorization", "BearerXtoken");
    assert_eq!(
        set_eng.evaluate_request(&mut ctx_set_miss).get_outcome(),
        JwksVerifyOutcome::Rejected
    );
    set_req_hdr(&mut ctx_set_miss, "Authorization", "Bearer    ");
    assert_eq!(
        set_eng.evaluate_request(&mut ctx_set_miss).get_outcome(),
        JwksVerifyOutcome::Rejected
    );

    let mut shard0_toks: Vec<String> = Vec::new();
    let mut nonce: usize = 0;
    while shard0_toks.len() < 4 {
        let candidate: String = sign_hs256(
            "{\"alg\":\"HS256\",\"kid\":\"k1\"}",
            &format!("{{\"sub\":\"u{nonce}\",\"exp\":2000}}"),
            secret,
        );
        if shard_index_for_hash(xxhash3_bytes(candidate.as_bytes())) == 0 {
            shard0_toks.push(candidate);
        }
        nonce += 1;
    }
    assert!(set_eng.verify_token_at(&shard0_toks[0], 1000).is_ok());
    assert!(
        set_eng
            .inner
            .lookup_token_cache(
                xxhash3_bytes(shard0_toks[0].as_bytes()),
                b"collision-different-bytes",
                1000
            )
            .is_none()
    );
    assert!(set_eng.verify_token_at(&shard0_toks[0], 1020).is_ok());
    assert!(set_eng.verify_token_at(&shard0_toks[1], 1040).is_ok());
    assert!(set_eng.verify_token_at(&shard0_toks[2], 1041).is_ok());
    let tok_exp_now: String = sign_hs256(
        "{\"alg\":\"HS256\",\"kid\":\"k1\"}",
        "{\"sub\":\"u-exp\",\"exp\":1000}",
        secret,
    );
    assert!(set_eng.verify_token_at(&tok_exp_now, 1000).is_ok());

    let jwks_empty_kid: String = format!(
        "{{\"keys\":[{{\"kty\":\"oct\",\"kid\":\"\",\"k\":\"{}\"}}]}}",
        encode_b64u(secret)
    );
    let empty_kid_eng: JwksVerifierEngine = JwksVerifierEngine::compile(
        JwksVerifierConfig::default()
            .with_allowed_algorithms_mask(ALG_BIT_HS256)
            .with_require_kid(false)
            .with_require_exp(false)
            .with_rotation_grace_secs(100)
            .with_emit_diagnostic_headers(true)
            .with_initial_jwks_json(&jwks_empty_kid),
    )
    .unwrap();
    let tok_empty_kid: String = sign_hs256("{\"alg\":\"HS256\"}", "{\"sub\":\"nk\"}", secret);
    let mut ctx_nk: Context = make_ctx(Method::Get, "/nk", HttpVersion::Http1_1);
    set_req_hdr(
        &mut ctx_nk,
        "Authorization",
        &format!("Bearer {tok_empty_kid}"),
    );
    let _: JwksVerifySummary = empty_kid_eng.evaluate_request(&mut ctx_nk);
    empty_kid_eng.apply_response(&mut ctx_nk);
    assert!(empty_kid_eng.retire_key_at("", 1000));
    empty_kid_eng.clear_token_cache();
    let mut ctx_grace: Context = make_ctx(Method::Get, "/nk", HttpVersion::Http1_1);
    set_req_hdr(
        &mut ctx_grace,
        "Authorization",
        &format!("Bearer {tok_empty_kid}"),
    );
    let sum_grace: JwksVerifySummary = empty_kid_eng
        .evaluate_request_internal(&mut ctx_grace, false, 1050)
        .0;
    assert_eq!(sum_grace.get_outcome(), JwksVerifyOutcome::VerifiedGraceKey);
    assert!(empty_kid_eng.verify_token_at(&tok_empty_kid, 1200).is_err());

    let zero_grace_eng: JwksVerifierEngine = JwksVerifierEngine::compile(
        JwksVerifierConfig::default()
            .with_allowed_algorithms_mask(ALG_BIT_HS256)
            .with_require_kid(false)
            .with_require_exp(false)
            .with_rotation_grace_secs(0)
            .with_initial_jwks_json(&jwks),
    )
    .unwrap();
    let k1_shard: usize = shard_index_for_hash(xxhash3_bytes(b"k1"));
    zero_grace_eng.inner.key_shards[k1_shard]
        .keys
        .write()
        .unwrap()
        .get_mut("k1")
        .unwrap()
        .retired_at_secs = Some(1000);
    assert!(matches!(
        zero_grace_eng.inner.resolve_jwk_by_kid("k1", 1000),
        Err(JwksRejectReason::KeyRetired)
    ));
    assert!(matches!(
        zero_grace_eng.inner.resolve_jwk_without_kid(1000),
        Err(JwksRejectReason::UnknownKid)
    ));
}
