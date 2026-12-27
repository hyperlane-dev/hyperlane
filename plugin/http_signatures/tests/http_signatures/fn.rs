use super::*;

async fn make_tcp_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_sock, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let stream: Stream = Stream::new(server_sock, RequestConfig::default(), false);
    (stream, client)
}

fn make_request_ctx(
    version: HttpVersion,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    req.set_version(version)
        .set_method(method)
        .set_path(path.to_owned());
    for &(name, value) in headers {
        req.get_mut_headers()
            .entry(name.to_owned())
            .or_default()
            .push_back(value.to_owned());
    }
    ctx
}

fn attach_pair(ctx: &mut Context, pair: &HttpSignatureHeaderPair) {
    let req: &mut Request = ctx.get_mut_request();
    req.get_mut_headers().insert(
        HEADER_SIGNATURE_INPUT.to_owned(),
        VecDeque::from([pair.get_signature_input().clone()]),
    );
    req.get_mut_headers().insert(
        HEADER_SIGNATURE.to_owned(),
        VecDeque::from([pair.get_signature().clone()]),
    );
}

#[test]
fn test_simd_helpers_base64_and_parsers() {
    assert!(!constant_time_eq_simd(b"abc", b"abcd"));
    assert!(constant_time_eq_simd(b"", b""));
    assert!(constant_time_eq_simd(b"short-eq", b"short-eq"));
    assert!(!constant_time_eq_simd(b"short-eq", b"short-ne"));
    assert!(constant_time_eq_simd(
        b"0123456789abcdef",
        b"0123456789abcdef"
    ));
    assert!(!constant_time_eq_simd(
        b"0123456789abcdef",
        b"0123456789abcde0"
    ));
    assert!(constant_time_eq_simd(
        b"0123456789abcdef01234567",
        b"0123456789abcdef01234567"
    ));
    assert!(!constant_time_eq_simd(
        b"0123456789abcdef01234567",
        b"0123456789abcdef01234560"
    ));
    assert!(constant_time_eq_simd(
        b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    ));
    assert!(!constant_time_eq_simd(
        b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeX"
    ));
    assert!(!is_valid_sf_key_simd(""));
    assert!(!is_valid_sf_key_simd("1bad"));
    assert!(!is_valid_sf_key_simd("Upper"));
    assert!(is_valid_sf_key_simd("*"));
    assert!(is_valid_sf_key_simd("sig1"));
    assert!(is_valid_sf_key_simd("a_b-c.d*9"));
    assert!(!is_valid_sf_key_simd("bad!key"));
    assert!(is_valid_sf_key_simd("exact16_key_0123"));
    assert!(!is_valid_sf_key_simd("exact16_key_012!"));
    assert!(is_valid_sf_key_simd("twenty_four_char_key_123"));
    assert!(!is_valid_sf_key_simd("twenty_four_char_key_!23"));
    assert!(is_valid_sf_key_simd("very_long_thirty_five_char_key_0123"));
    assert!(!is_valid_sf_key_simd("very_long_thirty_five_char_key_012!"));
    assert!(is_safe_sf_string("key-123"));
    assert!(!is_safe_sf_string("bad\"quote"));
    assert!(!is_safe_sf_string("bad\\slash"));
    assert!(!is_safe_sf_string("bad\nctl"));
    assert!(!is_safe_sf_string("bad\x7f"));
    assert!(is_valid_component_id("@method"));
    assert!(is_valid_component_id("@path"));
    assert!(is_valid_component_id("@authority"));
    assert!(is_valid_component_id("@query"));
    assert!(is_valid_component_id("@status"));
    assert!(!is_valid_component_id("@unknown"));
    assert!(!is_valid_component_id(""));
    assert!(is_valid_component_id("content-digest"));
    assert!(is_valid_component_id("x_custom_1"));
    assert!(!is_valid_component_id("Upper-Header"));
    assert!(is_valid_path_prefix("/"));
    assert!(is_valid_path_prefix("/api/v1"));
    assert!(!is_valid_path_prefix(""));
    assert!(!is_valid_path_prefix("api/v1"));
    assert!(!is_valid_path_prefix("/bad\npath"));
    assert!(!is_valid_path_prefix("/bad\x7f"));
    assert_eq!(normalize_prefix("/").as_ref(), "/");
    assert_eq!(normalize_prefix("///").as_ref(), "/");
    assert_eq!(normalize_prefix("/api/v1/").as_ref(), "/api/v1");
    assert!(prefix_matches_path("/", "/anything"));
    assert!(prefix_matches_path("/api", "/api"));
    assert!(prefix_matches_path("/api", "/api/users"));
    assert!(!prefix_matches_path("/api", "/apiv2"));
    assert!(!prefix_matches_path("/api/v1", "/a"));
    let mut b64_buf: [MaybeUninit<u8>; 16] = [const { MaybeUninit::uninit() }; 16];
    assert_eq!(base64_encode_into(b"f", &mut b64_buf), "Zg==");
    assert_eq!(base64_encode_into(b"fo", &mut b64_buf), "Zm8=");
    assert_eq!(base64_encode_into(b"foo", &mut b64_buf), "Zm9v");
    let mut dec_buf: [MaybeUninit<u8>; MAX_RAW_SIGNATURE_LEN] =
        [const { MaybeUninit::uninit() }; MAX_RAW_SIGNATURE_LEN];
    assert_eq!(base64_decode_into(b"", &mut dec_buf), None);
    assert_eq!(base64_decode_into(b"abc", &mut dec_buf), None);
    let oversized: Vec<u8> = vec![b'A'; 176];
    assert_eq!(base64_decode_into(&oversized, &mut dec_buf), None);
    assert_eq!(base64_decode_into(b"!!!!", &mut dec_buf), None);
    assert_eq!(base64_decode_into(b"Zg=x", &mut dec_buf), None);
    assert_eq!(base64_decode_into(b"Zg==AAAA", &mut dec_buf), None);
    assert_eq!(base64_decode_into(b"Zm!=", &mut dec_buf), None);
    assert_eq!(base64_decode_into(b"Zm8=AAAA", &mut dec_buf), None);
    assert_eq!(base64_decode_into(b"Zm9!", &mut dec_buf), None);
    assert_eq!(base64_decode_into(b"Zg==", &mut dec_buf), Some(1));
    assert_eq!(base64_decode_into(b"Zm8=", &mut dec_buf), Some(2));
    assert_eq!(base64_decode_into(b"Zm9v", &mut dec_buf), Some(3));
    let mut num_buf: [MaybeUninit<u8>; 20] = [const { MaybeUninit::uninit() }; 20];
    assert_eq!(format_u64_into(0, &mut num_buf), "0");
    assert_eq!(format_u64_into(1_700_000_000, &mut num_buf), "1700000000");
    assert_eq!(method_to_mask(&Method::Get), HTTP_SIG_METHOD_GET);
    assert_eq!(method_to_mask(&Method::Post), HTTP_SIG_METHOD_POST);
    assert_eq!(method_to_mask(&Method::Put), HTTP_SIG_METHOD_PUT);
    assert_eq!(method_to_mask(&Method::Delete), HTTP_SIG_METHOD_DELETE);
    assert_eq!(method_to_mask(&Method::Patch), HTTP_SIG_METHOD_PATCH);
    assert_eq!(method_to_mask(&Method::Head), HTTP_SIG_METHOD_HEAD);
    assert_eq!(method_to_mask(&Method::Options), HTTP_SIG_METHOD_OPTIONS);
    assert_eq!(
        method_to_mask(&Method::Unknown("PURGE".to_owned())),
        HTTP_SIG_METHOD_OTHER
    );
    assert_eq!(method_as_static_str(&Method::Get), Some("GET"));
    assert_eq!(method_as_static_str(&Method::Post), Some("POST"));
    assert_eq!(method_as_static_str(&Method::Put), Some("PUT"));
    assert_eq!(method_as_static_str(&Method::Delete), Some("DELETE"));
    assert_eq!(method_as_static_str(&Method::Patch), Some("PATCH"));
    assert_eq!(method_as_static_str(&Method::Head), Some("HEAD"));
    assert_eq!(method_as_static_str(&Method::Options), Some("OPTIONS"));
    assert_eq!(
        method_as_static_str(&Method::Unknown("PURGE".to_owned())),
        None
    );
    assert_eq!(
        find_signature_b64("junk, sig2=:Zm9v:, sig1=:Zg==:", "sig1"),
        Some("Zg==")
    );
    assert_eq!(find_signature_b64("sig1=not-bytes", "sig1"), None);
    assert_eq!(find_signature_b64("sig2=:Zg==:", "sig1"), None);
    let mut members: [&str; 8] = [""; 8];
    let n: usize = split_signature_input_members(
        "sig1=(\"@method\" \"@path\");keyid=\"a,b\", , sig2=(\"@path\");keyid=\"k2\"",
        &mut members,
    );
    assert_eq!(n, 2);
    assert_eq!(
        split_signature_input_members("sig1=(\"@method\",\"@path\");keyid=\"k1\"", &mut members),
        1
    );
    assert_eq!(
        split_signature_input_members("a,b,c,d,e,f,g,h,i,j", &mut members),
        8
    );
    assert!(parse_signature_input_member("no-equals").is_none());
    assert!(parse_signature_input_member("BAD=(\"@method\");keyid=\"k\"").is_none());
    assert!(parse_signature_input_member("sig1=noparen").is_none());
    assert!(parse_signature_input_member("sig1=(noclose").is_none());
    assert!(parse_signature_input_member("sig1=(\"@method\")").is_none());
    assert!(parse_signature_input_member("sig1=(\"@method\")badsep").is_none());
    assert!(parse_signature_input_member("sig1=(\"@method\");badparam").is_none());
    assert!(parse_signature_input_member("sig1=(\"@method\");keyid=unquoted").is_none());
    assert!(parse_signature_input_member("sig1=(\"@method\");keyid=\"\"").is_none());
    assert!(parse_signature_input_member("sig1=(\"@method\");keyid=\"k\\1\"").is_none());
    assert!(parse_signature_input_member("sig1=(\"@method\");alg=unquoted").is_none());
    assert!(parse_signature_input_member("sig1=(\"@method\");created=nan").is_none());
    assert!(parse_signature_input_member("sig1=(\"@method\");expires=nan").is_none());
    assert!(parse_signature_input_member("sig1=(\"@method\");nonce=unquoted").is_none());
    assert!(parse_signature_input_member("sig1=(\"@method\");nonce=\"\"").is_none());
    assert!(parse_signature_input_member("sig1=(\"@method\");nonce=\"n\\1\"").is_none());
    let ok_parsed: ParsedSignatureInput<'_> = parse_signature_input_member(
        "sig1=(\"@method\");keyid=\"k1\";alg=\"hmac-sha256\";created=10;expires=20;nonce=\"n1\";tag=\"t\"",
    )
    .unwrap();
    assert_eq!(ok_parsed.label, "sig1");
    assert_eq!(ok_parsed.key_id, "k1");
    assert_eq!(ok_parsed.alg, Some("hmac-sha256"));
    assert_eq!(ok_parsed.created, Some(10));
    assert_eq!(ok_parsed.expires, Some(20));
    assert_eq!(ok_parsed.nonce, Some("n1"));
    let mut comps: [&str; MAX_COVERED_COMPONENTS] = [""; MAX_COVERED_COMPONENTS];
    assert!(parse_covered_components("unquoted", &mut comps).is_none());
    assert!(parse_covered_components("\"@bad\"", &mut comps).is_none());
    let too_many: String = (0..=MAX_COVERED_COMPONENTS)
        .map(|_: usize| "\"@path\"")
        .collect::<Vec<&str>>()
        .join(" ");
    assert!(parse_covered_components(&too_many, &mut comps).is_none());
    assert_eq!(
        parse_covered_components("\"@method\" \"@path\"", &mut comps),
        Some(2)
    );
}

#[test]
fn test_enum_display_debug_and_wire_frames() {
    assert_eq!(
        HttpSignatureAlgorithm::HmacSha256.to_string(),
        ALG_HMAC_SHA256
    );
    assert_eq!(
        HttpSignatureAlgorithm::HmacSha512.to_string(),
        ALG_HMAC_SHA512
    );
    assert_eq!(HttpSignatureAlgorithm::Ed25519.to_string(), ALG_ED25519);
    assert_eq!(
        HttpSignatureAlgorithm::from_alg_str("hmac-sha256"),
        Some(HttpSignatureAlgorithm::HmacSha256)
    );
    assert_eq!(
        HttpSignatureAlgorithm::from_alg_str("hmac-sha512"),
        Some(HttpSignatureAlgorithm::HmacSha512)
    );
    assert_eq!(
        HttpSignatureAlgorithm::from_alg_str("ed25519"),
        Some(HttpSignatureAlgorithm::Ed25519)
    );
    assert_eq!(HttpSignatureAlgorithm::from_alg_str("rsa-pss"), None);
    let reasons: [HttpSignatureRejectReason; 8] = [
        HttpSignatureRejectReason::MissingHeader,
        HttpSignatureRejectReason::MalformedHeader,
        HttpSignatureRejectReason::UnknownKey,
        HttpSignatureRejectReason::AlgorithmMismatch,
        HttpSignatureRejectReason::ExpiredOrFuture,
        HttpSignatureRejectReason::ReplayedNonce,
        HttpSignatureRejectReason::MissingComponent,
        HttpSignatureRejectReason::InvalidSignature,
    ];
    for reason in reasons {
        let code: u8 = reason.to_code();
        assert_eq!(HttpSignatureRejectReason::from_code(code), Some(reason));
        let full: &[u8] = reason.wire_frame(false);
        let head: &[u8] = reason.wire_frame(true);
        let body: &[u8] = reason.json_body();
        assert!(full.ends_with(body));
        assert_eq!(full.len(), head.len() + body.len());
        let expected_cl: String = format!("content-length: {}\r\n\r\n", body.len());
        assert!(from_utf8(head).unwrap().ends_with(expected_cl.as_str()));
    }
    assert_eq!(HttpSignatureRejectReason::from_code(0), None);
    let errors: [HttpSignatureError; 10] = [
        HttpSignatureError::EmptyKeyId,
        HttpSignatureError::InvalidKeyId,
        HttpSignatureError::DuplicateKeyId,
        HttpSignatureError::EmptyKeyMaterial,
        HttpSignatureError::InvalidEd25519Key,
        HttpSignatureError::InvalidLabel,
        HttpSignatureError::InvalidComponent,
        HttpSignatureError::InvalidPrefix,
        HttpSignatureError::InvalidResponseSigningKey,
        HttpSignatureError::AlreadyInitialized,
    ];
    for err in errors {
        assert!(!err.to_string().is_empty());
    }
    let key: HttpSignatureKey = HttpSignatureKey::hmac_sha256("k1", b"super-secret-material");
    let dbg: String = format!("{key:?}");
    assert!(dbg.contains("k1"));
    assert!(dbg.contains("<redacted>"));
    assert!(!dbg.contains("super-secret-material"));
}

#[test]
fn test_config_validation_errors() {
    assert_eq!(
        HttpSignatureEngine::compile(HttpSignatureConfig::with_single_key(
            HttpSignatureKey::hmac_sha256("", b"s")
        ))
        .err(),
        Some(HttpSignatureError::EmptyKeyId)
    );
    assert_eq!(
        HttpSignatureEngine::compile(HttpSignatureConfig::with_single_key(
            HttpSignatureKey::hmac_sha256("bad\"id", b"s")
        ))
        .err(),
        Some(HttpSignatureError::InvalidKeyId)
    );
    assert_eq!(
        HttpSignatureEngine::compile(
            HttpSignatureConfig::with_single_key(HttpSignatureKey::hmac_sha256("dup", b"a"))
                .with_key(HttpSignatureKey::hmac_sha256("dup", b"b"))
        )
        .err(),
        Some(HttpSignatureError::DuplicateKeyId)
    );
    assert_eq!(
        HttpSignatureEngine::compile(HttpSignatureConfig::with_single_key(
            HttpSignatureKey::hmac_sha256("k1", b"")
        ))
        .err(),
        Some(HttpSignatureError::EmptyKeyMaterial)
    );
    assert_eq!(
        HttpSignatureEngine::compile(HttpSignatureConfig::with_single_key(
            HttpSignatureKey::hmac_sha512("k1", b"")
        ))
        .err(),
        Some(HttpSignatureError::EmptyKeyMaterial)
    );
    assert_eq!(
        HttpSignatureEngine::compile(HttpSignatureConfig::with_single_key(
            HttpSignatureKey::ed25519_public("e1", vec![1u8; 16])
        ))
        .err(),
        Some(HttpSignatureError::InvalidEd25519Key)
    );
    assert_eq!(
        HttpSignatureEngine::compile(HttpSignatureConfig::with_single_key(
            HttpSignatureKey::ed25519_seed("e1", vec![1u8; 16])
        ))
        .err(),
        Some(HttpSignatureError::InvalidEd25519Key)
    );
    assert_eq!(
        HttpSignatureEngine::compile(
            HttpSignatureConfig::with_single_key(HttpSignatureKey::hmac_sha256("k1", b"s"))
                .with_label("BAD_LABEL")
        )
        .err(),
        Some(HttpSignatureError::InvalidLabel)
    );
    assert_eq!(
        HttpSignatureEngine::compile(
            HttpSignatureConfig::with_single_key(HttpSignatureKey::hmac_sha256("k1", b"s"))
                .with_required_component("@invalid")
        )
        .err(),
        Some(HttpSignatureError::InvalidComponent)
    );
    assert_eq!(
        HttpSignatureEngine::compile(
            HttpSignatureConfig::with_single_key(HttpSignatureKey::hmac_sha256("k1", b"s"))
                .with_include_prefix("no-slash")
        )
        .err(),
        Some(HttpSignatureError::InvalidPrefix)
    );
    assert_eq!(
        HttpSignatureEngine::compile(
            HttpSignatureConfig::with_single_key(HttpSignatureKey::hmac_sha256("k1", b"s"))
                .with_exempt_prefix("no-slash")
        )
        .err(),
        Some(HttpSignatureError::InvalidPrefix)
    );
    assert_eq!(
        HttpSignatureEngine::compile(
            HttpSignatureConfig::with_single_key(HttpSignatureKey::hmac_sha256("k1", b"s"))
                .with_path_rule(HttpSignaturePathRule::new("no-slash"))
        )
        .err(),
        Some(HttpSignatureError::InvalidPrefix)
    );
    assert_eq!(
        HttpSignatureEngine::compile(
            HttpSignatureConfig::with_single_key(HttpSignatureKey::hmac_sha256("k1", b"s"))
                .with_path_rule(
                    HttpSignaturePathRule::new("/api").with_required_component("@invalid")
                )
        )
        .err(),
        Some(HttpSignatureError::InvalidComponent)
    );
    assert_eq!(
        HttpSignatureEngine::compile(
            HttpSignatureConfig::with_single_key(HttpSignatureKey::hmac_sha256("k1", b"s"))
                .with_response_signing(ResponseSigningConfig::new("k1").with_label("BAD"))
        )
        .err(),
        Some(HttpSignatureError::InvalidLabel)
    );
    assert_eq!(
        HttpSignatureEngine::compile(
            HttpSignatureConfig::with_single_key(HttpSignatureKey::hmac_sha256("k1", b"s"))
                .with_response_signing(ResponseSigningConfig::new("missing"))
        )
        .err(),
        Some(HttpSignatureError::InvalidResponseSigningKey)
    );
    assert_eq!(
        HttpSignatureEngine::compile(
            HttpSignatureConfig::with_single_key(HttpSignatureKey::ed25519_public(
                "pub1",
                vec![7u8; 32]
            ))
            .with_response_signing(ResponseSigningConfig::new("pub1"))
        )
        .err(),
        Some(HttpSignatureError::InvalidResponseSigningKey)
    );
    assert_eq!(
        HttpSignatureEngine::compile(
            HttpSignatureConfig::with_single_key(HttpSignatureKey::hmac_sha256("k1", b"s"))
                .with_response_signing(
                    ResponseSigningConfig::new("k1").with_covered_components(vec![
                        "@status"
                            .to_owned();
                        33
                    ])
                )
        )
        .err(),
        Some(HttpSignatureError::InvalidComponent)
    );
    assert_eq!(
        HttpSignatureEngine::compile(
            HttpSignatureConfig::with_single_key(HttpSignatureKey::hmac_sha256("k1", b"s"))
                .with_response_signing(
                    ResponseSigningConfig::new("k1").with_covered_component("@bad")
                )
        )
        .err(),
        Some(HttpSignatureError::InvalidComponent)
    );
}

#[test]
fn test_rfc9421_hmac256_hmac512_ed25519_and_vectors() {
    let rfc_secret: Vec<u8> = vec![
        0x73, 0x65, 0x63, 0x72, 0x65, 0x74, 0x2d, 0x6b, 0x65, 0x79, 0x2d, 0x32, 0x35, 0x36, 0x2d,
        0x30,
    ];
    let ed_seed: [u8; 32] = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ];
    let config: HttpSignatureConfig =
        HttpSignatureConfig::with_single_key(HttpSignatureKey::hmac_sha256("k256", rfc_secret))
            .with_key(HttpSignatureKey::hmac_sha512(
                "k512",
                b"secret-512-material",
            ))
            .with_key(HttpSignatureKey::ed25519_seed("ked", ed_seed))
            .with_required_components(vec![
                "@method".to_owned(),
                "@path".to_owned(),
                "@authority".to_owned(),
                "@query".to_owned(),
                "x-custom".to_owned(),
            ])
            .with_require_nonce(true)
            .with_max_clock_skew_secs(60)
            .with_max_signature_age_secs(300)
            .with_max_nonces(128);
    let engine: HttpSignatureEngine = HttpSignatureEngine::compile(config).unwrap();
    assert_eq!(engine.key_count(), 3);
    for (kid, alg, nonce) in [
        ("k256", HttpSignatureAlgorithm::HmacSha256, "n-256"),
        ("k512", HttpSignatureAlgorithm::HmacSha512, "n-512"),
        ("ked", HttpSignatureAlgorithm::Ed25519, "n-ed"),
    ] {
        let mut ctx: Context = make_request_ctx(
            HttpVersion::Http1_1,
            Method::Post,
            "/orders",
            &[
                ("host", "api.example.com"),
                ("x-custom", "first"),
                ("x-custom", "second"),
            ],
        );
        ctx.get_mut_request()
            .get_mut_querys()
            .insert("b".to_owned(), VecDeque::from(["2".to_owned()]));
        ctx.get_mut_request()
            .get_mut_querys()
            .insert("a".to_owned(), VecDeque::from(["1".to_owned()]));
        let params: HttpSignatureSignParams = HttpSignatureSignParams::new(kid)
            .with_label("sig1")
            .with_covered_components(vec![
                "@method".to_owned(),
                "@path".to_owned(),
                "@authority".to_owned(),
                "@query".to_owned(),
                "x-custom".to_owned(),
            ])
            .with_created(1_700_000_000)
            .with_expires(1_700_000_300)
            .with_nonce(nonce);
        let pair: HttpSignatureHeaderPair = engine
            .sign_request_headers(ctx.get_request(), &params)
            .unwrap();
        attach_pair(&mut ctx, &pair);
        let verified: VerifiedHttpSignature = engine
            .verify_request_at(&mut ctx, 1_700_000_010)
            .unwrap()
            .unwrap();
        assert_eq!(verified.get_label(), "sig1");
        assert_eq!(verified.get_key_id(), kid);
        assert_eq!(verified.get_algorithm(), alg);
        assert_eq!(verified.get_created(), Some(1_700_000_000));
        assert_eq!(verified.get_expires(), Some(1_700_000_300));
        assert_eq!(verified.get_nonce().as_deref(), Some(nonce));
        assert_eq!(verified.get_covered_components().len(), 5);
        assert_eq!(
            HttpSignaturesPlugin::verified_signature(&ctx),
            Some(verified)
        );
        assert_eq!(
            engine.verify_request_at(&mut ctx, 1_700_000_011),
            Err(HttpSignatureRejectReason::ReplayedNonce)
        );
    }
    let ed_pub: [u8; 32] = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ];
    let verify_only_engine: HttpSignatureEngine = HttpSignatureEngine::compile(
        HttpSignatureConfig::with_single_key(HttpSignatureKey::ed25519_public("ed-pub", ed_pub))
            .with_require_created(false),
    )
    .unwrap();
    let mut ed_ctx: Context = make_request_ctx(HttpVersion::Http1_1, Method::Get, "/ed", &[]);
    let sign_pair: HttpSignatureHeaderPair = engine
        .sign_request_headers(
            ed_ctx.get_request(),
            &HttpSignatureSignParams::new("ked")
                .with_covered_components(vec!["@method".to_owned(), "@path".to_owned()]),
        )
        .unwrap();
    let rewritten_input: String = sign_pair
        .get_signature_input()
        .replace("keyid=\"ked\"", "keyid=\"ed-pub\"");
    let custom_base: String = format!(
        "\"@method\": GET\n\"@path\": /ed\n\"@signature-params\": {}",
        rewritten_input.strip_prefix("sig1=").unwrap()
    );
    let key_pair: CompiledKey =
        CompiledKey::compile(&HttpSignatureKey::ed25519_seed("ked", ed_seed)).unwrap();
    let mut raw_ed: [MaybeUninit<u8>; ED25519_SIGNATURE_LEN] =
        [const { MaybeUninit::uninit() }; ED25519_SIGNATURE_LEN];
    let raw_len: usize = key_pair
        .sign_into(custom_base.as_bytes(), &mut raw_ed)
        .unwrap();
    let raw_slice: &[u8] = unsafe { from_raw_parts(raw_ed.as_ptr().cast::<u8>(), raw_len) };
    let mut b64_buf: [MaybeUninit<u8>; B64_LEN_64] = [const { MaybeUninit::uninit() }; B64_LEN_64];
    let b64_sig: &str = base64_encode_into(raw_slice, &mut b64_buf);
    ed_ctx.get_mut_request().get_mut_headers().insert(
        HEADER_SIGNATURE_INPUT.to_owned(),
        VecDeque::from([rewritten_input]),
    );
    ed_ctx.get_mut_request().get_mut_headers().insert(
        HEADER_SIGNATURE.to_owned(),
        VecDeque::from([format!("sig1=:{b64_sig}:")]),
    );
    assert!(
        verify_only_engine
            .verify_request(&mut ed_ctx)
            .unwrap()
            .is_some()
    );
    assert!(
        verify_only_engine
            .sign_request_headers(
                ed_ctx.get_request(),
                &HttpSignatureSignParams::new("ed-pub")
            )
            .is_none()
    );
    assert!(
        engine
            .sign_request_headers(
                ed_ctx.get_request(),
                &HttpSignatureSignParams::new("k256").with_label("BAD")
            )
            .is_none()
    );
    assert!(
        engine
            .sign_request_headers(
                ed_ctx.get_request(),
                &HttpSignatureSignParams::new("unknown")
            )
            .is_none()
    );
    assert!(
        engine
            .sign_request_headers(
                ed_ctx.get_request(),
                &HttpSignatureSignParams::new("k256")
                    .with_covered_components(vec!["@bad".to_owned()])
            )
            .is_none()
    );
    assert!(
        engine
            .sign_request_headers(
                ed_ctx.get_request(),
                &HttpSignatureSignParams::new("k256").with_covered_components(vec![
                    "@path"
                        .to_owned();
                    33
                ])
            )
            .is_none()
    );
    assert!(
        engine
            .sign_request_headers(
                ed_ctx.get_request(),
                &HttpSignatureSignParams::new("k256")
                    .with_covered_components(vec!["@status".to_owned()])
            )
            .is_none()
    );
}

#[test]
fn test_all_rejection_reasons_rules_rotation_and_heap_spill() {
    let config: HttpSignatureConfig = HttpSignatureConfig::with_single_key(
        HttpSignatureKey::hmac_sha256("k1", b"secret-1").with_expires_at(1_700_000_500),
    )
    .with_key(HttpSignatureKey::hmac_sha512("k2", b"secret-2"))
    .with_mode(HttpSignatureMode::Enforce)
    .with_label("sig1")
    .with_method_mask((HTTP_SIG_METHOD_GET | HTTP_SIG_METHOD_POST) | HTTP_SIG_METHOD_OTHER)
    .with_include_prefix("/api")
    .with_exempt_prefix("/api/public")
    .with_path_rule(HttpSignaturePathRule::new("/api/bypass").with_bypass(true))
    .with_path_rule(
        HttpSignaturePathRule::new("/api/monitor").with_mode(HttpSignatureMode::Monitor),
    )
    .with_path_rule(
        HttpSignaturePathRule::new("/api/optional")
            .with_mode(HttpSignatureMode::VerifyIfPresent)
            .with_required_component("@method"),
    )
    .with_max_nonces(64);
    let engine: HttpSignatureEngine = HttpSignatureEngine::compile(config).unwrap();
    let mut put_ctx: Context = make_request_ctx(HttpVersion::Http1_1, Method::Put, "/api/x", &[]);
    assert!(
        engine
            .verify_request_at(&mut put_ctx, 1_700_000_100)
            .unwrap()
            .is_none()
    );
    let mut outside_ctx: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Get, "/other", &[]);
    assert!(
        engine
            .verify_request_at(&mut outside_ctx, 1_700_000_100)
            .unwrap()
            .is_none()
    );
    let mut exempt_ctx: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Get, "/api/public/x", &[]);
    assert!(
        engine
            .verify_request_at(&mut exempt_ctx, 1_700_000_100)
            .unwrap()
            .is_none()
    );
    let mut bypass_ctx: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Get, "/api/bypass/x", &[]);
    assert!(
        engine
            .verify_request_at(&mut bypass_ctx, 1_700_000_100)
            .unwrap()
            .is_none()
    );
    let mut opt_ctx: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Get, "/api/optional/x", &[]);
    assert!(
        engine
            .verify_request_at(&mut opt_ctx, 1_700_000_100)
            .unwrap()
            .is_none()
    );
    let mut opt_partial_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Get,
        "/api/optional/x",
        &[(HEADER_SIGNATURE, "sig1=:Zg==:")],
    );
    assert_eq!(
        engine.verify_request_at(&mut opt_partial_ctx, 1_700_000_100),
        Err(HttpSignatureRejectReason::MissingHeader)
    );
    let mut mon_ctx: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Get, "/api/monitor/x", &[]);
    assert!(
        engine
            .verify_request_at(&mut mon_ctx, 1_700_000_100)
            .unwrap()
            .is_none()
    );
    let mut missing_ctx: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Get, "/api/data", &[]);
    assert_eq!(
        engine.verify_request_at(&mut missing_ctx, 1_700_000_100),
        Err(HttpSignatureRejectReason::MissingHeader)
    );
    let mut empty_in_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Get,
        "/api/data",
        &[
            (HEADER_SIGNATURE_INPUT, "   "),
            (HEADER_SIGNATURE, "sig1=:Zg==:"),
        ],
    );
    assert_eq!(
        engine.verify_request_at(&mut empty_in_ctx, 1_700_000_100),
        Err(HttpSignatureRejectReason::MalformedHeader)
    );
    let mut wrong_lbl_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Get,
        "/api/data",
        &[
            (HEADER_SIGNATURE_INPUT, "other=(\"@method\");keyid=\"k1\""),
            (HEADER_SIGNATURE, "other=:Zg==:"),
        ],
    );
    assert_eq!(
        engine.verify_request_at(&mut wrong_lbl_ctx, 1_700_000_100),
        Err(HttpSignatureRejectReason::MissingHeader)
    );
    let mut mal_sig_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Get,
        "/api/data",
        &[
            (
                HEADER_SIGNATURE_INPUT,
                "sig1=(\"@method\" \"@path\");keyid=\"k1\";created=1700000100",
            ),
            (HEADER_SIGNATURE, "sig2=:Zg==:"),
        ],
    );
    assert_eq!(
        engine.verify_request_at(&mut mal_sig_ctx, 1_700_000_100),
        Err(HttpSignatureRejectReason::MalformedHeader)
    );
    let mut mal_b64_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Get,
        "/api/data",
        &[
            (
                HEADER_SIGNATURE_INPUT,
                "sig1=(\"@method\" \"@path\");keyid=\"k1\";created=1700000100",
            ),
            (HEADER_SIGNATURE, "sig1=:!!!:"),
        ],
    );
    assert_eq!(
        engine.verify_request_at(&mut mal_b64_ctx, 1_700_000_100),
        Err(HttpSignatureRejectReason::MalformedHeader)
    );
    let mut unk_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Get,
        "/api/data",
        &[
            (
                HEADER_SIGNATURE_INPUT,
                "sig1=(\"@method\" \"@path\");keyid=\"nope\";created=1700000100",
            ),
            (HEADER_SIGNATURE, "sig1=:Zg==:"),
        ],
    );
    assert_eq!(
        engine.verify_request_at(&mut unk_ctx, 1_700_000_100),
        Err(HttpSignatureRejectReason::UnknownKey)
    );
    let mut bad_alg_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Get,
        "/api/data",
        &[
            (
                HEADER_SIGNATURE_INPUT,
                "sig1=(\"@method\" \"@path\");keyid=\"k1\";alg=\"rsa\";created=1700000100",
            ),
            (HEADER_SIGNATURE, "sig1=:Zg==:"),
        ],
    );
    assert_eq!(
        engine.verify_request_at(&mut bad_alg_ctx, 1_700_000_100),
        Err(HttpSignatureRejectReason::AlgorithmMismatch)
    );
    let mut wrong_alg_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Get,
        "/api/data",
        &[
            (
                HEADER_SIGNATURE_INPUT,
                "sig1=(\"@method\" \"@path\");keyid=\"k1\";alg=\"hmac-sha512\";created=1700000100",
            ),
            (HEADER_SIGNATURE, "sig1=:Zg==:"),
        ],
    );
    assert_eq!(
        engine.verify_request_at(&mut wrong_alg_ctx, 1_700_000_100),
        Err(HttpSignatureRejectReason::AlgorithmMismatch)
    );
    let mut key_exp_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Get,
        "/api/data",
        &[
            (
                HEADER_SIGNATURE_INPUT,
                "sig1=(\"@method\" \"@path\");keyid=\"k1\";created=1700000600",
            ),
            (HEADER_SIGNATURE, "sig1=:Zg==:"),
        ],
    );
    assert_eq!(
        engine.verify_request_at(&mut key_exp_ctx, 1_700_000_600),
        Err(HttpSignatureRejectReason::ExpiredOrFuture)
    );
    let mut no_created_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Get,
        "/api/data",
        &[
            (
                HEADER_SIGNATURE_INPUT,
                "sig1=(\"@method\" \"@path\");keyid=\"k1\"",
            ),
            (HEADER_SIGNATURE, "sig1=:Zg==:"),
        ],
    );
    assert_eq!(
        engine.verify_request_at(&mut no_created_ctx, 1_700_000_100),
        Err(HttpSignatureRejectReason::ExpiredOrFuture)
    );
    let mut future_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Get,
        "/api/data",
        &[
            (
                HEADER_SIGNATURE_INPUT,
                "sig1=(\"@method\" \"@path\");keyid=\"k1\";created=1700000300",
            ),
            (HEADER_SIGNATURE, "sig1=:Zg==:"),
        ],
    );
    assert_eq!(
        engine.verify_request_at(&mut future_ctx, 1_700_000_100),
        Err(HttpSignatureRejectReason::ExpiredOrFuture)
    );
    let mut old_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Get,
        "/api/data",
        &[
            (
                HEADER_SIGNATURE_INPUT,
                "sig1=(\"@method\" \"@path\");keyid=\"k1\";created=1699999000",
            ),
            (HEADER_SIGNATURE, "sig1=:Zg==:"),
        ],
    );
    assert_eq!(
        engine.verify_request_at(&mut old_ctx, 1_700_000_100),
        Err(HttpSignatureRejectReason::ExpiredOrFuture)
    );
    let mut inv_exp_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Get,
        "/api/data",
        &[
            (
                HEADER_SIGNATURE_INPUT,
                "sig1=(\"@method\" \"@path\");keyid=\"k1\";created=1700000100;expires=1700000050",
            ),
            (HEADER_SIGNATURE, "sig1=:Zg==:"),
        ],
    );
    assert_eq!(
        engine.verify_request_at(&mut inv_exp_ctx, 1_700_000_100),
        Err(HttpSignatureRejectReason::ExpiredOrFuture)
    );
    let mut past_exp_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Get,
        "/api/data",
        &[
            (
                HEADER_SIGNATURE_INPUT,
                "sig1=(\"@method\" \"@path\");keyid=\"k1\";created=1700000000;expires=1700000010",
            ),
            (HEADER_SIGNATURE, "sig1=:Zg==:"),
        ],
    );
    assert_eq!(
        engine.verify_request_at(&mut past_exp_ctx, 1_700_000_100),
        Err(HttpSignatureRejectReason::ExpiredOrFuture)
    );
    let mut mal_comp_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Get,
        "/api/data",
        &[
            (
                HEADER_SIGNATURE_INPUT,
                "sig1=(unquoted);keyid=\"k1\";created=1700000100",
            ),
            (HEADER_SIGNATURE, "sig1=:Zg==:"),
        ],
    );
    assert_eq!(
        engine.verify_request_at(&mut mal_comp_ctx, 1_700_000_100),
        Err(HttpSignatureRejectReason::MalformedHeader)
    );
    let mut miss_req_comp_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Get,
        "/api/data",
        &[
            (
                HEADER_SIGNATURE_INPUT,
                "sig1=(\"@method\");keyid=\"k1\";created=1700000100",
            ),
            (HEADER_SIGNATURE, "sig1=:Zg==:"),
        ],
    );
    assert_eq!(
        engine.verify_request_at(&mut miss_req_comp_ctx, 1_700_000_100),
        Err(HttpSignatureRejectReason::MissingComponent)
    );
    let mut miss_hdr_comp_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Get,
        "/api/data",
        &[
            (
                HEADER_SIGNATURE_INPUT,
                "sig1=(\"@method\" \"@path\" \"@authority\");keyid=\"k1\";created=1700000100",
            ),
            (HEADER_SIGNATURE, "sig1=:Zg==:"),
        ],
    );
    assert_eq!(
        engine.verify_request_at(&mut miss_hdr_comp_ctx, 1_700_000_100),
        Err(HttpSignatureRejectReason::MissingComponent)
    );
    let mut empty_host_ctx: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Get, "/api/data", &[]);
    empty_host_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(HEADER_HOST.to_owned(), VecDeque::new());
    empty_host_ctx.get_mut_request().get_mut_headers().insert(
        HEADER_SIGNATURE_INPUT.to_owned(),
        VecDeque::from([
            "sig1=(\"@method\" \"@path\" \"@authority\");keyid=\"k1\";created=1700000100"
                .to_owned(),
        ]),
    );
    empty_host_ctx.get_mut_request().get_mut_headers().insert(
        HEADER_SIGNATURE.to_owned(),
        VecDeque::from(["sig1=:Zg==:".to_owned()]),
    );
    assert_eq!(
        engine.verify_request_at(&mut empty_host_ctx, 1_700_000_100),
        Err(HttpSignatureRejectReason::MissingComponent)
    );
    let mut empty_custom_ctx: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Get, "/api/data", &[]);
    empty_custom_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert("x-empty".to_owned(), VecDeque::new());
    empty_custom_ctx.get_mut_request().get_mut_headers().insert(
        HEADER_SIGNATURE_INPUT.to_owned(),
        VecDeque::from([
            "sig1=(\"@method\" \"@path\" \"x-empty\");keyid=\"k1\";created=1700000100".to_owned(),
        ]),
    );
    empty_custom_ctx.get_mut_request().get_mut_headers().insert(
        HEADER_SIGNATURE.to_owned(),
        VecDeque::from(["sig1=:Zg==:".to_owned()]),
    );
    assert_eq!(
        engine.verify_request_at(&mut empty_custom_ctx, 1_700_000_100),
        Err(HttpSignatureRejectReason::MissingComponent)
    );
    let mut miss_custom_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Get,
        "/api/data",
        &[
            (
                HEADER_SIGNATURE_INPUT,
                "sig1=(\"@method\" \"@path\" \"x-absent\");keyid=\"k1\";created=1700000100",
            ),
            (HEADER_SIGNATURE, "sig1=:Zg==:"),
        ],
    );
    assert_eq!(
        engine.verify_request_at(&mut miss_custom_ctx, 1_700_000_100),
        Err(HttpSignatureRejectReason::MissingComponent)
    );
    let mut bad_sig_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Get,
        "/api/data",
        &[
            (
                HEADER_SIGNATURE_INPUT,
                "bad-member, sig1=(\"@method\" \"@path\");keyid=\"k1\";created=1700000100",
            ),
            (
                HEADER_SIGNATURE,
                "sig1=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:",
            ),
        ],
    );
    assert_eq!(
        engine.verify_request_at(&mut bad_sig_ctx, 1_700_000_100),
        Err(HttpSignatureRejectReason::InvalidSignature)
    );
    let huge_val: String = "x".repeat(2200);
    let mut spill_ctx: Context = make_request_ctx(
        HttpVersion::Http1_1,
        Method::Unknown("CUSTOM".to_owned()),
        "/api/spill",
        &[("x-huge", huge_val.as_str())],
    );
    let spill_pair: HttpSignatureHeaderPair = engine
        .sign_request_headers(
            spill_ctx.get_request(),
            &HttpSignatureSignParams::new("k1")
                .with_covered_components(vec![
                    "@method".to_owned(),
                    "@path".to_owned(),
                    "@query".to_owned(),
                    "x-huge".to_owned(),
                ])
                .with_created(1_700_000_100)
                .with_nonce("n-spill"),
        )
        .unwrap();
    attach_pair(&mut spill_ctx, &spill_pair);
    assert!(
        engine
            .verify_request_at(&mut spill_ctx, 1_700_000_100)
            .unwrap()
            .is_some()
    );
    let mut empty_path_ctx: Context = make_request_ctx(HttpVersion::Http1_1, Method::Get, "", &[]);
    let root_engine: HttpSignatureEngine = HttpSignatureEngine::compile(
        HttpSignatureConfig::with_single_key(HttpSignatureKey::hmac_sha256("k1", b"s"))
            .with_require_created(false)
            .with_require_nonce(true)
            .with_max_nonces(1),
    )
    .unwrap();
    let mut exp_only_ctx: Context = make_request_ctx(HttpVersion::Http1_1, Method::Get, "/r", &[]);
    let exp_only_pair: HttpSignatureHeaderPair = root_engine
        .sign_request_headers(
            exp_only_ctx.get_request(),
            &HttpSignatureSignParams::new("k1")
                .with_expires(1_700_000_150)
                .with_nonce("reuse-after-exp"),
        )
        .unwrap();
    attach_pair(&mut exp_only_ctx, &exp_only_pair);
    assert!(
        root_engine
            .verify_request_at(&mut exp_only_ctx, 1_700_000_100)
            .unwrap()
            .is_some()
    );
    let mut exp_reuse_ctx: Context = make_request_ctx(HttpVersion::Http1_1, Method::Get, "/r", &[]);
    let exp_reuse_pair: HttpSignatureHeaderPair = root_engine
        .sign_request_headers(
            exp_reuse_ctx.get_request(),
            &HttpSignatureSignParams::new("k1")
                .with_expires(1_700_000_500)
                .with_nonce("reuse-after-exp"),
        )
        .unwrap();
    attach_pair(&mut exp_reuse_ctx, &exp_reuse_pair);
    assert!(
        root_engine
            .verify_request_at(&mut exp_reuse_ctx, 1_700_000_200)
            .unwrap()
            .is_some()
    );
    let mut exp_retain_ctx: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Get, "/r", &[]);
    let exp_retain_pair: HttpSignatureHeaderPair = root_engine
        .sign_request_headers(
            exp_retain_ctx.get_request(),
            &HttpSignatureSignParams::new("k1")
                .with_expires(1_700_000_900)
                .with_nonce("fresh-after-retain"),
        )
        .unwrap();
    attach_pair(&mut exp_retain_ctx, &exp_retain_pair);
    assert!(
        root_engine
            .verify_request_at(&mut exp_retain_ctx, 1_700_000_600)
            .unwrap()
            .is_some()
    );
    let p_no_nonce: HttpSignatureHeaderPair = root_engine
        .sign_request_headers(
            empty_path_ctx.get_request(),
            &HttpSignatureSignParams::new("k1").with_created(1_700_000_100),
        )
        .unwrap();
    attach_pair(&mut empty_path_ctx, &p_no_nonce);
    assert_eq!(
        root_engine.verify_request_at(&mut empty_path_ctx, 1_700_000_100),
        Err(HttpSignatureRejectReason::ReplayedNonce)
    );
    for idx in 0..80u32 {
        let mut n_ctx: Context = make_request_ctx(HttpVersion::Http1_1, Method::Get, "/r", &[]);
        let n_str: String = format!("nonce-{idx}");
        let pair: HttpSignatureHeaderPair = root_engine
            .sign_request_headers(
                n_ctx.get_request(),
                &HttpSignatureSignParams::new("k1")
                    .with_created(1_700_000_100)
                    .with_nonce(n_str),
            )
            .unwrap();
        attach_pair(&mut n_ctx, &pair);
        assert!(
            root_engine
                .verify_request_at(&mut n_ctx, 1_700_000_100)
                .unwrap()
                .is_some()
        );
    }
    assert_eq!(engine.key_count(), 2);
    engine
        .rotate_keys(vec![HttpSignatureKey::hmac_sha256("k3", b"secret-3")])
        .unwrap();
    assert_eq!(engine.key_count(), 1);
    let mut k3_ctx: Context = make_request_ctx(HttpVersion::Http1_1, Method::Get, "/api/rot", &[]);
    let k3_pair: HttpSignatureHeaderPair = engine
        .sign_request_headers(
            k3_ctx.get_request(),
            &HttpSignatureSignParams::new("k3").with_created(1_700_000_100),
        )
        .unwrap();
    attach_pair(&mut k3_ctx, &k3_pair);
    assert!(
        engine
            .verify_request_at(&mut k3_ctx, 1_700_000_100)
            .unwrap()
            .is_some()
    );
    let snap: HttpSignatureMetricsSnapshot = engine.metrics();
    assert!(snap.get_verified() >= 2);
    assert!(snap.get_rejected_missing() >= 2);
    assert!(snap.get_rejected_malformed() >= 3);
    assert!(snap.get_rejected_unknown_key() >= 1);
    assert!(snap.get_rejected_algorithm() >= 2);
    assert!(snap.get_rejected_expired() >= 5);
    assert!(snap.get_rejected_missing_component() >= 4);
    assert!(snap.get_rejected_signature() >= 1);
    assert!(snap.get_bypassed() >= 5);
    assert!(snap.get_monitored() >= 1);
    engine.reset_metrics();
    assert_eq!(engine.metrics(), HttpSignatureMetricsSnapshot::default());
}

#[test]
fn test_response_signing_and_rotation_checks() {
    let disabled_engine: HttpSignatureEngine = HttpSignatureEngine::compile(
        HttpSignatureConfig::with_single_key(HttpSignatureKey::hmac_sha256("k1", b"s")),
    )
    .unwrap();
    let mut disabled_ctx: Context = make_request_ctx(HttpVersion::Http1_1, Method::Get, "/", &[]);
    assert!(!disabled_engine.sign_response(&mut disabled_ctx));
    let rs_cfg: ResponseSigningConfig = ResponseSigningConfig::new("k1")
        .with_label("resp1")
        .with_covered_components(vec![
            "@status".to_owned(),
            "@method".to_owned(),
            "content-type".to_owned(),
            "x-missing".to_owned(),
            "x-empty".to_owned(),
            "x-multi".to_owned(),
        ])
        .with_include_created(true)
        .with_expires_in_secs(120)
        .with_include_nonce(true);
    let engine: HttpSignatureEngine = HttpSignatureEngine::compile(
        HttpSignatureConfig::with_single_key(HttpSignatureKey::hmac_sha256("k1", b"resp-secret"))
            .with_response_signing(rs_cfg),
    )
    .unwrap();
    assert_eq!(
        engine.rotate_keys(vec![HttpSignatureKey::hmac_sha256("other", b"x")]),
        Err(HttpSignatureError::InvalidResponseSigningKey)
    );
    assert_eq!(
        engine.rotate_keys(vec![HttpSignatureKey::ed25519_public("k1", vec![5u8; 32])]),
        Err(HttpSignatureError::InvalidResponseSigningKey)
    );
    let mut ctx: Context = make_request_ctx(HttpVersion::Http1_1, Method::Get, "/items", &[]);
    ctx.get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_header(CONTENT_TYPE, "application/json");
    ctx.get_mut_response()
        .get_mut_headers()
        .insert("x-empty".to_owned(), VecDeque::new());
    ctx.get_mut_response().get_mut_headers().insert(
        "x-multi".to_owned(),
        VecDeque::from(["v1".to_owned(), "v2".to_owned()]),
    );
    assert!(engine.sign_response_at(&mut ctx, 1_700_000_200));
    let sig_in: &str = ctx
        .get_response()
        .get_headers()
        .get(HEADER_SIGNATURE_INPUT)
        .unwrap()
        .back()
        .unwrap()
        .as_str();
    let sig_val: &str = ctx
        .get_response()
        .get_headers()
        .get(HEADER_SIGNATURE)
        .unwrap()
        .back()
        .unwrap()
        .as_str();
    assert!(sig_in.starts_with("resp1=(\"@status\" \"content-type\" \"x-multi\");created=1700000200;expires=1700000320;keyid=\"k1\";alg=\"hmac-sha256\";nonce=\""));
    assert!(sig_val.starts_with("resp1=:"));
    assert!(sig_val.ends_with(':'));
    assert_eq!(engine.metrics().get_responses_signed(), 1);
    let no_meta_engine: HttpSignatureEngine = HttpSignatureEngine::compile(
        HttpSignatureConfig::with_single_key(HttpSignatureKey::hmac_sha256("k1", b"resp-secret"))
            .with_response_signing(
                ResponseSigningConfig::new("k1")
                    .with_include_created(false)
                    .with_include_nonce(false),
            ),
    )
    .unwrap();
    let mut ctx2: Context = make_request_ctx(HttpVersion::Http1_1, Method::Get, "/", &[]);
    ctx2.get_mut_response()
        .set_status_code(HttpStatus::Created.code());
    assert!(no_meta_engine.sign_response(&mut ctx2));
    let hmac512_resp_engine: HttpSignatureEngine = HttpSignatureEngine::compile(
        HttpSignatureConfig::with_single_key(HttpSignatureKey::hmac_sha512("k512", b"s512"))
            .with_response_signing(ResponseSigningConfig::new("k512")),
    )
    .unwrap();
    assert!(hmac512_resp_engine.sign_response(&mut ctx2));
    let ed_resp_engine: HttpSignatureEngine = HttpSignatureEngine::compile(
        HttpSignatureConfig::with_single_key(HttpSignatureKey::ed25519_seed("ked", [9u8; 32]))
            .with_response_signing(ResponseSigningConfig::new("ked")),
    )
    .unwrap();
    assert!(ed_resp_engine.sign_response(&mut ctx2));
}

#[tokio::test]
async fn test_global_plugin_hooks_and_wire_emission() {
    assert!(!HttpSignaturesPlugin::is_initialized());
    assert!(HttpSignaturesPlugin::engine().is_none());
    assert_eq!(
        HttpSignaturesPlugin::metrics(),
        HttpSignatureMetricsSnapshot::default()
    );
    HttpSignaturesPlugin::reset_metrics();
    assert!(HttpSignaturesPlugin::rotate_keys(vec![]).is_ok());
    let (mut s0, _c0): (Stream, TcpStream) = make_tcp_pair().await;
    let mut ctx0: Context = make_request_ctx(HttpVersion::Http1_1, Method::Get, "/pre", &[]);
    assert_eq!(
        HttpSignaturesRequestHook::try_handle_sync(&mut s0, &mut ctx0),
        Some(Status::Continue)
    );
    let req_h0: HttpSignaturesRequestHook =
        HttpSignaturesRequestHook::new(&mut s0, &mut ctx0).await;
    assert_eq!(req_h0.handle(&mut s0, &mut ctx0).await, Status::Continue);
    assert_eq!(
        HttpSignaturesResponseHook::try_handle_sync(&mut s0, &mut ctx0),
        Some(Status::Continue)
    );
    let resp_h0: HttpSignaturesResponseHook =
        HttpSignaturesResponseHook::new(&mut s0, &mut ctx0).await;
    assert_eq!(resp_h0.handle(&mut s0, &mut ctx0).await, Status::Continue);
    let cfg: HttpSignatureConfig = HttpSignatureConfig::with_single_key(
        HttpSignatureKey::hmac_sha256("gk1", b"global-secret"),
    )
    .with_response_signing(ResponseSigningConfig::new("gk1"));
    let engine: HttpSignatureEngine = HttpSignaturesPlugin::init(cfg.clone()).unwrap();
    assert!(HttpSignaturesPlugin::is_initialized());
    assert!(HttpSignaturesPlugin::engine().is_some());
    assert_eq!(
        HttpSignaturesPlugin::init(cfg).err(),
        Some(HttpSignatureError::AlreadyInitialized)
    );
    let (mut s1, mut c1): (Stream, TcpStream) = make_tcp_pair().await;
    let mut rej_ctx: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Get, "/protected", &[]);
    assert_eq!(
        HttpSignaturesRequestHook::try_handle_sync(&mut s1, &mut rej_ctx),
        None
    );
    store_pending_reject(&mut rej_ctx, HttpSignatureRejectReason::InvalidSignature);
    let req_h1: HttpSignaturesRequestHook =
        HttpSignaturesRequestHook::new(&mut s1, &mut rej_ctx).await;
    assert_eq!(req_h1.handle(&mut s1, &mut rej_ctx).await, Status::Reject);
    drop(s1);
    let mut buf1: Vec<u8> = Vec::new();
    let _: usize = c1.read_to_end(&mut buf1).await.unwrap();
    assert_eq!(buf1.as_slice(), WIRE_401_INVALID_SIGNATURE);
    let (mut s2, mut c2): (Stream, TcpStream) = make_tcp_pair().await;
    let mut direct_rej: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Head, "/protected", &[]);
    let req_h2: HttpSignaturesRequestHook =
        HttpSignaturesRequestHook::new(&mut s2, &mut direct_rej).await;
    assert_eq!(
        req_h2.handle(&mut s2, &mut direct_rej).await,
        Status::Reject
    );
    drop(s2);
    let mut buf2: Vec<u8> = Vec::new();
    let _: usize = c2.read_to_end(&mut buf2).await.unwrap();
    assert_eq!(buf2.as_slice(), WIRE_401_MISSING_HEAD);
    let (mut s3, _c3): (Stream, TcpStream) = make_tcp_pair().await;
    let mut h2_get: Context = make_request_ctx(HttpVersion::Http2, Method::Get, "/protected", &[]);
    HttpSignatureEngine::emit_reject_response(
        &mut s3,
        &mut h2_get,
        HttpSignatureRejectReason::UnknownKey,
    )
    .await;
    assert_eq!(
        h2_get.get_response().get_status_code(),
        HttpStatus::Unauthorized.code()
    );
    assert_eq!(
        h2_get.get_response().get_body().as_slice(),
        BODY_401_UNKNOWN_KEY
    );
    let mut h2_head: Context =
        make_request_ctx(HttpVersion::Http2, Method::Head, "/protected", &[]);
    HttpSignatureEngine::emit_reject_response(
        &mut s3,
        &mut h2_head,
        HttpSignatureRejectReason::UnknownKey,
    )
    .await;
    assert!(h2_head.get_response().get_body().is_empty());
    let mut ok_ctx: Context = make_request_ctx(HttpVersion::Http1_1, Method::Get, "/ok", &[]);
    let now: u64 = current_unix_secs();
    let pair: HttpSignatureHeaderPair = engine
        .sign_request_headers(
            ok_ctx.get_request(),
            &HttpSignatureSignParams::new("gk1").with_created(now),
        )
        .unwrap();
    attach_pair(&mut ok_ctx, &pair);
    assert_eq!(
        HttpSignaturesRequestHook::try_handle_sync(&mut s3, &mut ok_ctx),
        Some(Status::Continue)
    );
    let req_h3: HttpSignaturesRequestHook =
        HttpSignaturesRequestHook::new(&mut s3, &mut ok_ctx).await;
    assert_eq!(req_h3.handle(&mut s3, &mut ok_ctx).await, Status::Continue);
    ok_ctx
        .get_mut_response()
        .set_status_code(HttpStatus::Ok.code());
    assert_eq!(
        HttpSignaturesResponseHook::try_handle_sync(&mut s3, &mut ok_ctx),
        Some(Status::Continue)
    );
    let resp_h3: HttpSignaturesResponseHook =
        HttpSignaturesResponseHook::new(&mut s3, &mut ok_ctx).await;
    assert_eq!(resp_h3.handle(&mut s3, &mut ok_ctx).await, Status::Continue);
    assert!(
        ok_ctx
            .get_response()
            .get_headers()
            .contains_key(HEADER_SIGNATURE)
    );
    HttpSignaturesPlugin::rotate_keys(vec![HttpSignatureKey::hmac_sha256("gk1", b"rotated")])
        .unwrap();
    assert!(HttpSignaturesPlugin::metrics().get_verified() >= 2);
    HttpSignaturesPlugin::reset_metrics();
    assert_eq!(
        HttpSignaturesPlugin::metrics(),
        HttpSignatureMetricsSnapshot::default()
    );

    let mut small_sig_hdrs: RequestHeaders = RequestHeaders::default();
    small_sig_hdrs.insert(
        "x-len-fifteen-1".to_owned(),
        VecDeque::from(["v".to_owned()]),
    );
    small_sig_hdrs.insert("x-len-nin".to_owned(), VecDeque::from(["v".to_owned()]));
    assert_eq!(extract_sig_headers_fast(&small_sig_hdrs), (None, None));
    let mut big_sig_hdrs: RequestHeaders = RequestHeaders::default();
    for i in 0..20usize {
        big_sig_hdrs.insert(format!("x-bh-{i}"), VecDeque::from(["1".to_owned()]));
    }
    big_sig_hdrs.insert(
        HEADER_SIGNATURE.to_owned(),
        VecDeque::from(["sig1=:AA==:".to_owned()]),
    );
    assert_eq!(
        extract_sig_headers_fast(&big_sig_hdrs).1,
        Some("sig1=:AA==:")
    );

    let mut resp_h: ResponseHeaders = ResponseHeaders::default();
    resp_h.insert(HEADER_SIGNATURE.to_owned(), VecDeque::new());
    set_response_header_reusing_slot(&mut resp_h, HEADER_SIGNATURE, "sig1=:BB==:");
    let mut big_resp_h: ResponseHeaders = ResponseHeaders::default();
    for i in 0..20usize {
        big_resp_h.insert(format!("x-rh-{i}"), VecDeque::from(["1".to_owned()]));
    }
    set_response_header_reusing_slot(&mut big_resp_h, HEADER_SIGNATURE, "sig1=:CC==:");
    set_response_header_reusing_slot(&mut big_resp_h, HEADER_SIGNATURE, "sig1=:DD==:");

    let mut v_ctx: Context = Context::default();
    assert!(read_verified_attr_fast(&v_ctx).is_none());
    v_ctx.set_attribute("other", 1u8);
    assert!(read_verified_attr_fast(&v_ctx).is_none());
    let v1: VerifiedHttpSignature = VerifiedHttpSignature {
        label: "sig1".to_owned(),
        key_id: "k1".to_owned(),
        algorithm: HttpSignatureAlgorithm::HmacSha256,
        created: Some(1),
        expires: Some(2),
        nonce: None,
        covered_components: vec!["@method".to_owned()],
    };
    store_verified_attr_reusing_slot(&mut v_ctx, &v1);
    let v2: VerifiedHttpSignature = VerifiedHttpSignature {
        label: "sig1".to_owned(),
        key_id: "k1".to_owned(),
        algorithm: HttpSignatureAlgorithm::HmacSha256,
        created: Some(1),
        expires: Some(2),
        nonce: Some("n1".to_owned()),
        covered_components: vec!["@method".to_owned(), "@path".to_owned()],
    };
    store_verified_attr_reusing_slot(&mut v_ctx, &v2);
    let v3: VerifiedHttpSignature = VerifiedHttpSignature {
        nonce: Some("n2".to_owned()),
        ..v2.clone()
    };
    store_verified_attr_reusing_slot(&mut v_ctx, &v3);
    let shared_v: ArcAnySendSync =
        Arc::clone(v_ctx.get_attributes().get(ATTR_MAP_KEY_VERIFIED).unwrap());
    store_verified_attr_reusing_slot(&mut v_ctx, &v1);
    drop(shared_v);
    let mut big_v_ctx: Context = Context::default();
    for i in 0..20usize {
        big_v_ctx.set_attribute(format!("vk_{i}"), i);
    }
    assert!(read_verified_attr_fast(&big_v_ctx).is_none());
    store_verified_attr_reusing_slot(&mut big_v_ctx, &v1);
    assert!(read_verified_attr_fast(&big_v_ctx).is_some());
    store_verified_attr_reusing_slot(&mut big_v_ctx, &v2);

    assert!(find_signature_b64("s", "sig1").is_none());
    assert!(find_signature_b64("sig1!:AA==:", "sig1").is_none());
    assert!(find_signature_b64("sig1=:AA==!", "sig1").is_none());
    assert_eq!(
        find_signature_b64("sig1=:AA==:, sig2=:BB==:", "sig1"),
        Some("AA==")
    );

    let root_rule_eng: HttpSignatureEngine = HttpSignatureEngine::compile(
        HttpSignatureConfig::default()
            .with_key(HttpSignatureKey::hmac_sha256("k1", b"sec"))
            .with_path_rule(HttpSignaturePathRule::new("/").with_bypass(true)),
    )
    .unwrap();
    let mut rr_ctx: Context = make_request_ctx(HttpVersion::Http1_1, Method::Get, "/anything", &[]);
    assert_eq!(
        root_rule_eng.verify_request_at(&mut rr_ctx, 1_700_000_100),
        Ok(None)
    );

    let root_ex_eng: HttpSignatureEngine = HttpSignatureEngine::compile(
        HttpSignatureConfig::default()
            .with_key(HttpSignatureKey::hmac_sha256("k1", b"sec"))
            .with_exempt_prefix("/"),
    )
    .unwrap();
    let mut re_ctx: Context = make_request_ctx(HttpVersion::Http1_1, Method::Get, "/anything", &[]);
    assert_eq!(
        root_ex_eng.verify_request_at(&mut re_ctx, 1_700_000_100),
        Ok(None)
    );

    let root_inc_eng: HttpSignatureEngine = HttpSignatureEngine::compile(
        HttpSignatureConfig::default()
            .with_key(HttpSignatureKey::hmac_sha256("k1", b"sec"))
            .with_include_prefix("/"),
    )
    .unwrap();
    let mut ri_ctx: Context = make_request_ctx(HttpVersion::Http1_1, Method::Get, "/anything", &[]);
    assert_eq!(
        root_inc_eng.verify_request_at(&mut ri_ctx, 1_700_000_100),
        Err(HttpSignatureRejectReason::MissingHeader)
    );

    let inc_miss_eng: HttpSignatureEngine = HttpSignatureEngine::compile(
        HttpSignatureConfig::default()
            .with_key(HttpSignatureKey::hmac_sha256("k1", b"sec"))
            .with_path_rule(HttpSignaturePathRule::new("/admin").with_bypass(true))
            .with_exempt_prefix("/health")
            .with_include_prefix("/api"),
    )
    .unwrap();
    let mut im1: Context = make_request_ctx(HttpVersion::Http1_1, Method::Get, "/app", &[]);
    assert_eq!(
        inc_miss_eng.verify_request_at(&mut im1, 1_700_000_100),
        Ok(None)
    );
    let mut im2: Context = make_request_ctx(HttpVersion::Http1_1, Method::Get, "/zzz", &[]);
    assert_eq!(
        inc_miss_eng.verify_request_at(&mut im2, 1_700_000_100),
        Ok(None)
    );
    let mut im3: Context = make_request_ctx(HttpVersion::Http1_1, Method::Get, "/", &[]);
    assert_eq!(
        inc_miss_eng.verify_request_at(&mut im3, 1_700_000_100),
        Ok(None)
    );

    let ex_only_eng: HttpSignatureEngine = HttpSignatureEngine::compile(
        HttpSignatureConfig::default()
            .with_key(HttpSignatureKey::hmac_sha256("k1", b"sec"))
            .with_exempt_prefix("/health"),
    )
    .unwrap();
    let mut eo_ctx: Context = make_request_ctx(HttpVersion::Http1_1, Method::Get, "/other", &[]);
    assert_eq!(
        ex_only_eng.verify_request_at(&mut eo_ctx, 1_700_000_100),
        Err(HttpSignatureRejectReason::MissingHeader)
    );

    let long_label: String = "l".repeat(120);
    let long_kid: String = "k".repeat(420);
    let long_sign_eng: HttpSignatureEngine = HttpSignatureEngine::compile(
        HttpSignatureConfig::default()
            .with_key(HttpSignatureKey::hmac_sha256(long_kid.clone(), b"long-sec"))
            .with_response_signing(
                ResponseSigningConfig::new(long_kid)
                    .with_label(long_label)
                    .with_include_nonce(true),
            ),
    )
    .unwrap();
    let mut long_resp_ctx: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Get, "/long", &[]);
    long_resp_ctx.get_mut_response().set_status_code(200);
    assert!(long_sign_eng.sign_response_at(&mut long_resp_ctx, 1_700_000_100));
    assert!(
        long_resp_ctx
            .get_response()
            .get_headers()
            .contains_key(HEADER_SIGNATURE)
    );

    let long_lbl_only_eng: HttpSignatureEngine = HttpSignatureEngine::compile(
        HttpSignatureConfig::default()
            .with_key(HttpSignatureKey::hmac_sha256("k1", b"sec"))
            .with_response_signing(ResponseSigningConfig::new("k1").with_label("s".repeat(100))),
    )
    .unwrap();
    let mut long_lbl_ctx: Context =
        make_request_ctx(HttpVersion::Http1_1, Method::Get, "/long2", &[]);
    long_lbl_ctx.get_mut_response().set_status_code(200);
    assert!(long_lbl_only_eng.sign_response_at(&mut long_lbl_ctx, 1_700_000_100));

    let rot_eng: HttpSignatureEngine = HttpSignatureEngine::compile(
        HttpSignatureConfig::default()
            .with_key(HttpSignatureKey::hmac_sha256("k1", b"sec1"))
            .with_response_signing(ResponseSigningConfig::new("k1")),
    )
    .unwrap();
    let mut rot_ctx: Context = make_request_ctx(HttpVersion::Http1_1, Method::Get, "/rot", &[]);
    rot_ctx.get_mut_response().set_status_code(200);
    assert!(rot_eng.sign_response_at(&mut rot_ctx, 1_700_000_100));
    let p_rot1: HttpSignatureHeaderPair = rot_eng
        .sign_request_headers(
            rot_ctx.get_request(),
            &HttpSignatureSignParams::new("k1").with_created(1_700_000_100),
        )
        .unwrap();
    attach_pair(&mut rot_ctx, &p_rot1);
    assert!(
        rot_eng
            .verify_request_at(&mut rot_ctx, 1_700_000_100)
            .is_ok()
    );
    rot_eng
        .rotate_keys(vec![
            HttpSignatureKey::hmac_sha256("k1", b"sec1-new"),
            HttpSignatureKey::hmac_sha256("k2", b"sec2"),
        ])
        .unwrap();
    assert!(rot_eng.sign_response_at(&mut rot_ctx, 1_700_000_100));
    let mut rot_ctx2: Context = make_request_ctx(HttpVersion::Http1_1, Method::Get, "/rot", &[]);
    let p_rot2: HttpSignatureHeaderPair = rot_eng
        .sign_request_headers(
            rot_ctx2.get_request(),
            &HttpSignatureSignParams::new("k2").with_created(1_700_000_100),
        )
        .unwrap();
    attach_pair(&mut rot_ctx2, &p_rot2);
    assert!(
        rot_eng
            .verify_request_at(&mut rot_ctx2, 1_700_000_100)
            .is_ok()
    );
}
