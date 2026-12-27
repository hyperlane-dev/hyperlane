use super::*;

async fn make_connected_stream() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client_task: JoinHandle<TcpStream> =
        spawn(async move { TcpStream::connect(addr).await.unwrap() });
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let client_tcp: TcpStream = client_task.await.unwrap();
    let stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    (stream, client_tcp)
}

fn make_ctx(method: Method, path: &str, version: HttpVersion) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    let _: &mut Request = req
        .set_method(method)
        .set_path(path.to_owned())
        .set_version(version);
    ctx
}

fn set_req_hdr(ctx: &mut Context, key: &str, val: &str) {
    let mut vals: VecDeque<String> = VecDeque::new();
    vals.push_back(val.to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(key.to_owned(), vals);
}

#[test]
fn test_simd_and_media_type_scanners() {
    assert_eq!(find_either_byte_simd(b"short", b';', b','), None);
    assert_eq!(find_either_byte_simd(b"a;b", b';', b','), Some(1));
    assert_eq!(find_either_byte_simd(b"a,b", b';', b','), Some(1));
    let long_match: &[u8] = b"0123456789abcdef0123456789abcde;tail";
    assert_eq!(find_either_byte_simd(long_match, b';', b','), Some(31));
    let long_miss: &[u8] = b"0123456789abcdef0123456789abcdef";
    assert_eq!(find_either_byte_simd(long_miss, b';', b','), None);

    assert!(is_cbor_media_type("application/cbor", false));
    assert!(is_cbor_media_type(
        "Application/CBOR; charset=utf-8; version=1",
        false
    ));
    assert!(is_cbor_media_type("application/problem+cbor", true));
    assert!(!is_cbor_media_type("application/problem+cbor", false));
    assert!(!is_cbor_media_type("invalid+cbor", true));
    assert!(!is_cbor_media_type("text/plain", true));
    assert!(!is_cbor_media_type("cbor", true));

    assert!(is_json_media_type("application/json; charset=utf-8"));
    assert!(is_json_media_type("application/problem+json"));
    assert!(!is_json_media_type("bad+json"));
    assert!(!is_json_media_type("text/html"));
    assert!(!is_json_media_type("json"));
}

#[test]
fn test_accept_quality_and_negotiation() {
    assert_eq!(parse_accept_quality(""), None);
    assert_eq!(parse_accept_quality("1"), Some(1000));
    assert_eq!(parse_accept_quality("1.0"), Some(1000));
    assert_eq!(parse_accept_quality("1.000"), Some(1000));
    assert_eq!(parse_accept_quality("1.001"), None);
    assert_eq!(parse_accept_quality("1.0000"), None);
    assert_eq!(parse_accept_quality("1x"), None);
    assert_eq!(parse_accept_quality("0"), Some(0));
    assert_eq!(parse_accept_quality("0.5"), Some(500));
    assert_eq!(parse_accept_quality("0.25"), Some(250));
    assert_eq!(parse_accept_quality("0.125"), Some(125));
    assert_eq!(parse_accept_quality("0.1234"), None);
    assert_eq!(parse_accept_quality("0.1a"), None);
    assert_eq!(parse_accept_quality("0x"), None);
    assert_eq!(parse_accept_quality("2"), None);

    assert_eq!(
        negotiate_accept_format(None, true, false),
        CborNegotiatedFormat::Default
    );
    assert_eq!(
        negotiate_accept_format(None, true, true),
        CborNegotiatedFormat::Cbor
    );
    assert_eq!(
        negotiate_accept_format(Some("   "), true, false),
        CborNegotiatedFormat::Default
    );
    assert_eq!(
        negotiate_accept_format(Some("   "), true, true),
        CborNegotiatedFormat::Cbor
    );
    assert_eq!(
        negotiate_accept_format(
            Some(
                "application/json;q=0.5, , application/cbor;version=1;q=0.9, application/cbor;q=bad"
            ),
            true,
            false
        ),
        CborNegotiatedFormat::Cbor
    );
    assert_eq!(
        negotiate_accept_format(
            Some(
                "application/cbor;q=0.3, application/cbor;q=0.8, application/json;q=0.9, application/json;q=0.4"
            ),
            true,
            false
        ),
        CborNegotiatedFormat::Json
    );
    assert_eq!(
        negotiate_accept_format(
            Some("application/*;q=0.5, application/*;q=0.7"),
            true,
            false
        ),
        CborNegotiatedFormat::Default
    );
    assert_eq!(
        negotiate_accept_format(Some("*/*;q=0.2, */*;q=0.8"), true, false),
        CborNegotiatedFormat::Default
    );
    assert_eq!(
        negotiate_accept_format(Some("text/html, text/plain"), true, false),
        CborNegotiatedFormat::Unacceptable
    );
    assert_eq!(
        negotiate_accept_format(Some("application/cbor;q=0"), true, true),
        CborNegotiatedFormat::Unacceptable
    );
    assert_eq!(
        negotiate_accept_format(Some("application/cbor;q=0.5"), true, true),
        CborNegotiatedFormat::Cbor
    );
    assert_eq!(
        negotiate_accept_format(Some("application/problem+cbor;foo=bar;q=1"), true, false),
        CborNegotiatedFormat::Cbor
    );
}

#[test]
fn test_config_validation_and_presets() {
    let mut bad_depth_zero: CborCodecConfig = CborCodecConfig::default();
    let _: &mut CborCodecConfig = bad_depth_zero.set_max_depth(0);
    let err_depth_zero: CborCodecError = CborCodecEngine::new(bad_depth_zero).err().unwrap();
    assert_eq!(err_depth_zero, CborCodecError::InvalidMaxDepth(0));
    assert!(err_depth_zero.to_string().contains("max_depth"));

    let mut bad_depth_hi: CborCodecConfig = CborCodecConfig::default();
    let _: &mut CborCodecConfig = bad_depth_hi.set_max_depth(257);
    assert_eq!(
        CborCodecEngine::new(bad_depth_hi).err().unwrap(),
        CborCodecError::InvalidMaxDepth(257)
    );

    let mut bad_items: CborCodecConfig = CborCodecConfig::default();
    let _: &mut CborCodecConfig = bad_items.set_max_items(0);
    let err_items: CborCodecError = CborCodecEngine::new(bad_items).err().unwrap();
    assert_eq!(err_items, CborCodecError::InvalidMaxItems);
    assert!(err_items.to_string().contains("max_items"));

    let mut bad_bytes: CborCodecConfig = CborCodecConfig::default();
    let _: &mut CborCodecConfig = bad_bytes.set_max_body_bytes(0);
    let err_bytes: CborCodecError = CborCodecEngine::new(bad_bytes).err().unwrap();
    assert_eq!(err_bytes, CborCodecError::InvalidMaxBodyBytes);
    assert!(err_bytes.to_string().contains("max_body_bytes"));

    let mut bad_rule_bytes: CborCodecRouteRule =
        CborCodecRouteRule::exact("/x", CborCodecMode::BridgeJson);
    let _: &mut CborCodecRouteRule = bad_rule_bytes.set_max_body_bytes(Some(0));
    let mut cfg_rule_bytes: CborCodecConfig = CborCodecConfig::default();
    let _: &mut CborCodecConfig = cfg_rule_bytes.set_route_rules(vec![bad_rule_bytes]);
    assert_eq!(
        CborCodecEngine::new(cfg_rule_bytes).err().unwrap(),
        CborCodecError::InvalidMaxBodyBytes
    );

    for bad_path in [
        "",
        "no-slash",
        "/bad?q=1",
        "/bad#frag",
        "/bad\x01x",
        "/bad\x7fx",
    ] {
        let mut cfg: CborCodecConfig = CborCodecConfig::default();
        let _: &mut CborCodecConfig = cfg.set_route_rules(vec![CborCodecRouteRule::exact(
            bad_path,
            CborCodecMode::Exempt,
        )]);
        let err: CborCodecError = CborCodecEngine::new(cfg).err().unwrap();
        assert!(matches!(err, CborCodecError::InvalidPathRule(_)));
        assert!(err.to_string().contains("route path rule"));
    }

    assert!(
        CborCodecError::AlreadyInitialized
            .to_string()
            .contains("already initialized")
    );
    for kind in [
        CborViolationKind::Truncated,
        CborViolationKind::ReservedAdditionalInfo,
        CborViolationKind::IndefiniteLengthDisallowed,
        CborViolationKind::NonCanonicalEncoding,
        CborViolationKind::InvalidUtf8,
        CborViolationKind::MaxDepthExceeded,
        CborViolationKind::MaxItemsExceeded,
        CborViolationKind::MaxBodyBytesExceeded,
        CborViolationKind::DuplicateMapKey,
        CborViolationKind::DisallowedTag,
        CborViolationKind::TrailingBytes,
        CborViolationKind::InvalidJson,
        CborViolationKind::TranscodeUnsupported,
    ] {
        let err: CborCodecError = CborCodecError::CodecViolation(kind);
        assert!(err.to_string().contains(&kind.to_string()));
    }

    for preset in [
        CborCodecPreset::StrictIot,
        CborCodecPreset::ApiBridge,
        CborCodecPreset::CanonicalDeterministic,
        CborCodecPreset::PassthroughValidate,
        CborCodecPreset::MonitorAudit,
    ] {
        let engine: CborCodecEngine = CborCodecEngine::from_preset(preset);
        let _: CborNegotiatedFormat = engine.negotiate_accept(Some("application/cbor"));
    }
}

#[test]
fn test_route_matching_and_headers() {
    let mut rule_pref_short: CborCodecRouteRule =
        CborCodecRouteRule::prefix("/api/", CborCodecMode::PassthroughValidate);
    let _: &mut CborCodecRouteRule = rule_pref_short.set_require_deterministic(Some(true));
    let mut rule_pref_long: CborCodecRouteRule =
        CborCodecRouteRule::prefix("/api/iot", CborCodecMode::StrictCborOnly);
    let _: &mut CborCodecRouteRule = rule_pref_long.set_max_body_bytes(Some(128));
    let rule_root: CborCodecRouteRule = CborCodecRouteRule::prefix("/", CborCodecMode::BridgeJson);
    let rule_exact: CborCodecRouteRule = CborCodecRouteRule::exempt_exact("/healthz");
    let rule_exempt_pref: CborCodecRouteRule = CborCodecRouteRule::exempt_prefix("/static");
    let mut cfg: CborCodecConfig = CborCodecConfig::default();
    let _: &mut CborCodecConfig = cfg.set_route_rules(vec![
        rule_pref_short,
        rule_pref_long,
        rule_root,
        rule_exact,
        rule_exempt_pref,
    ]);
    let engine: CborCodecEngine = CborCodecEngine::new(cfg).unwrap();
    assert_eq!(
        engine.inner.resolve_policy("/healthz").0,
        CborCodecMode::Exempt
    );
    assert_eq!(
        engine.inner.resolve_policy("/static/a").0,
        CborCodecMode::Exempt
    );
    assert_eq!(
        engine.inner.resolve_policy("/api/iot/dev"),
        (CborCodecMode::StrictCborOnly, false, 128)
    );
    assert_eq!(
        engine.inner.resolve_policy("/api/v1"),
        (
            CborCodecMode::PassthroughValidate,
            true,
            DEFAULT_MAX_BODY_BYTES
        )
    );
    assert_eq!(
        engine.inner.resolve_policy("/api2"),
        (CborCodecMode::BridgeJson, false, DEFAULT_MAX_BODY_BYTES)
    );
    assert_eq!(
        engine.inner.resolve_policy("/"),
        (CborCodecMode::BridgeJson, false, DEFAULT_MAX_BODY_BYTES)
    );

    let mut cfg_no_root: CborCodecConfig = CborCodecConfig::default();
    let _: &mut CborCodecConfig = cfg_no_root.set_route_rules(vec![CborCodecRouteRule::prefix(
        "/api",
        CborCodecMode::StrictCborOnly,
    )]);
    let engine_no_root: CborCodecEngine = CborCodecEngine::new(cfg_no_root).unwrap();
    assert_eq!(
        engine_no_root.inner.resolve_policy("/other").0,
        CborCodecMode::BridgeJson
    );
    assert_eq!(
        engine_no_root.inner.resolve_policy("/apx").0,
        CborCodecMode::BridgeJson
    );
    assert_eq!(
        engine_no_root.inner.resolve_policy("/").0,
        CborCodecMode::BridgeJson
    );
    assert!(!matches_segment_prefix("noslash", "/"));

    let mut ctx: Context = make_ctx(Method::Get, "/", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx, "Content-Type", "application/cbor");
    assert_eq!(
        find_request_header_value(ctx.get_request().get_headers(), HEADER_CONTENT_TYPE_LOWER),
        Some("application/cbor")
    );
    assert_eq!(
        find_request_header_value(ctx.get_request().get_headers(), HEADER_ACCEPT_LOWER),
        None
    );

    let mut resp: Response = Response::default();
    merge_vary_accept(&mut resp);
    assert_eq!(
        find_response_header_value(resp.get_headers(), HEADER_VARY_LOWER),
        Some("Accept")
    );
    merge_vary_accept(&mut resp);
    assert_eq!(
        find_response_header_value(resp.get_headers(), HEADER_VARY_LOWER),
        Some("Accept")
    );

    let mut resp2: Response = Response::default();
    let _: &mut Response = resp2.set_header("Vary", "Accept-Encoding");
    merge_vary_accept(&mut resp2);
    assert_eq!(
        find_response_header_value(resp2.get_headers(), HEADER_VARY_LOWER),
        Some("Accept-Encoding, Accept")
    );

    let mut resp3: Response = Response::default();
    let _: &mut Response = resp3.set_header("Vary", "   ");
    merge_vary_accept(&mut resp3);
    assert_eq!(
        find_response_header_value(resp3.get_headers(), HEADER_VARY_LOWER),
        Some("Accept")
    );

    let mut resp4: Response = Response::default();
    let _: &mut Response = resp4.set_header("Vary", "*");
    merge_vary_accept(&mut resp4);
    assert_eq!(
        find_response_header_value(resp4.get_headers(), HEADER_VARY_LOWER),
        Some("*")
    );
}

#[test]
fn test_cbor_validation_edge_cases_and_limits() {
    let mut cfg: CborCodecConfig = CborCodecConfig::default();
    let _: &mut CborCodecConfig = cfg
        .set_require_deterministic(false)
        .set_reject_duplicate_keys(true)
        .set_max_depth(4)
        .set_max_items(20)
        .set_max_body_bytes(64);
    let engine: CborCodecEngine = CborCodecEngine::new(cfg.clone()).unwrap();

    assert_eq!(
        engine.validate_cbor(&[]),
        Err(CborCodecError::CodecViolation(CborViolationKind::Truncated))
    );
    assert_eq!(
        engine.validate_cbor(&[0u8; 65]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::MaxBodyBytesExceeded
        ))
    );
    assert_eq!(
        engine.validate_cbor(&[0x1C]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::ReservedAdditionalInfo
        ))
    );
    assert_eq!(
        engine.validate_cbor(&[0x18]),
        Err(CborCodecError::CodecViolation(CborViolationKind::Truncated))
    );
    assert_eq!(
        engine.validate_cbor(&[0x19, 0x01]),
        Err(CborCodecError::CodecViolation(CborViolationKind::Truncated))
    );
    assert_eq!(
        engine.validate_cbor(&[0x1A, 0x01, 0x02]),
        Err(CborCodecError::CodecViolation(CborViolationKind::Truncated))
    );
    assert_eq!(
        engine.validate_cbor(&[0x1B, 0x01, 0x02, 0x03]),
        Err(CborCodecError::CodecViolation(CborViolationKind::Truncated))
    );
    assert_eq!(
        engine.validate_cbor(&[0x1F]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::IndefiniteLengthDisallowed
        ))
    );
    assert_eq!(
        engine.validate_cbor(&[0xDF]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::IndefiniteLengthDisallowed
        ))
    );
    assert_eq!(
        engine.validate_cbor(&[0xFF]),
        Err(CborCodecError::CodecViolation(CborViolationKind::Truncated))
    );
    assert_eq!(
        engine.validate_cbor(&[0xF8, 0x10]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::NonCanonicalEncoding
        ))
    );
    assert_eq!(
        engine.validate_cbor(&[0x00, 0x01]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::TrailingBytes
        ))
    );
    assert_eq!(
        engine.validate_cbor(&[0x42, 0xAA]),
        Err(CborCodecError::CodecViolation(CborViolationKind::Truncated))
    );
    assert_eq!(
        engine.validate_cbor(&[0x62, 0xFF, 0xFE]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::InvalidUtf8
        ))
    );

    assert!(
        !engine
            .validate_cbor(&[0x5F, 0x41, 0x01, 0xFF])
            .unwrap()
            .get_is_deterministic()
    );
    assert_eq!(
        engine
            .validate_cbor(&[0x7F, 0x61, b'a', 0xFF])
            .unwrap()
            .get_item_count(),
        2
    );
    assert_eq!(
        engine.validate_cbor(&[0x5F]),
        Err(CborCodecError::CodecViolation(CborViolationKind::Truncated))
    );
    assert_eq!(
        engine.validate_cbor(&[0x5F, 0x61, b'a', 0xFF]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::IndefiniteLengthDisallowed
        ))
    );
    assert_eq!(
        engine.validate_cbor(&[0x5F, 0x5F, 0xFF, 0xFF]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::IndefiniteLengthDisallowed
        ))
    );
    assert_eq!(
        engine.validate_cbor(&[0x5F, 0x45, 0x01]),
        Err(CborCodecError::CodecViolation(CborViolationKind::Truncated))
    );
    assert_eq!(
        engine.validate_cbor(&[0x7F, 0x62, 0xFF, 0xFE, 0xFF]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::InvalidUtf8
        ))
    );
    let mut indef_many_chunks: Vec<u8> = vec![0x40; 24];
    indef_many_chunks[0] = 0x5F;
    indef_many_chunks[23] = 0xFF;
    assert_eq!(
        engine.validate_cbor(&indef_many_chunks),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::MaxItemsExceeded
        ))
    );

    assert!(engine.validate_cbor(&[0x9F, 0x01, 0xFF]).is_ok());
    assert_eq!(
        engine.validate_cbor(&[0x9F]),
        Err(CborCodecError::CodecViolation(CborViolationKind::Truncated))
    );
    assert!(
        engine
            .validate_cbor(&[0xBF, 0x61, b'a', 0x01, 0x61, b'b', 0x02, 0xFF])
            .is_ok()
    );
    assert_eq!(
        engine.validate_cbor(&[0xBF]),
        Err(CborCodecError::CodecViolation(CborViolationKind::Truncated))
    );
    assert_eq!(
        engine.validate_cbor(&[0xBF, 0x61, b'a', 0xFF]),
        Err(CborCodecError::CodecViolation(CborViolationKind::Truncated))
    );
    assert_eq!(
        engine.validate_cbor(&[0xBF, 0x61, b'a', 0x01, 0x61, b'a', 0x02, 0xFF]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::DuplicateMapKey
        ))
    );
    assert_eq!(
        engine.validate_cbor(&[0xA2, 0x61, b'k', 0x01, 0x61, b'k', 0x02]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::DuplicateMapKey
        ))
    );

    let mut cfg_allow_dup: CborCodecConfig = cfg.clone();
    let _: &mut CborCodecConfig = cfg_allow_dup.set_reject_duplicate_keys(false);
    let engine_dup: CborCodecEngine = CborCodecEngine::new(cfg_allow_dup).unwrap();
    assert!(
        engine_dup
            .validate_cbor(&[0xA2, 0x61, b'k', 0x01, 0x61, b'k', 0x02])
            .is_ok()
    );
    assert!(
        engine_dup
            .validate_cbor(&[0xBF, 0x61, b'k', 0x01, 0x61, b'k', 0x02, 0xFF])
            .is_ok()
    );

    assert!(engine.validate_cbor(&[0x80]).is_ok());
    assert!(engine.validate_cbor(&[0xA0]).is_ok());
    assert_eq!(
        engine.validate_cbor(&[0x81, 0x81, 0x81, 0x81, 0x80]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::MaxDepthExceeded
        ))
    );
    assert_eq!(
        engine.validate_cbor(&[0x81, 0x81, 0x81, 0x81, 0x81, 0x00]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::MaxDepthExceeded
        ))
    );
    assert_eq!(
        engine.validate_cbor(&[0x9F, 0x9F, 0x9F, 0x9F, 0x9F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::MaxDepthExceeded
        ))
    );
    assert_eq!(
        engine.validate_cbor(&[0xA1, 0x01, 0xA1, 0x01, 0xA1, 0x01, 0xA1, 0x01, 0xA0]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::MaxDepthExceeded
        ))
    );
    assert_eq!(
        engine.validate_cbor(&[
            0xA1, 0x01, 0xA1, 0x01, 0xA1, 0x01, 0xA1, 0x01, 0xA1, 0x01, 0x01
        ]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::MaxDepthExceeded
        ))
    );
    assert_eq!(
        engine.validate_cbor(&[0xBF, 0x01, 0xBF, 0x01, 0xBF, 0x01, 0xBF, 0x01, 0xBF, 0xFF]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::MaxDepthExceeded
        ))
    );
    assert_eq!(
        engine.validate_cbor(&[0xC0, 0xC0, 0xC0, 0xC0, 0xC0, 0x01]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::MaxDepthExceeded
        ))
    );
    assert_eq!(
        engine.validate_cbor(&[0x98, 25]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::MaxItemsExceeded
        ))
    );
    assert_eq!(
        engine.validate_cbor(&[0xB8, 15]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::MaxItemsExceeded
        ))
    );
    let mut too_many: Vec<u8> = vec![0x95];
    too_many.extend_from_slice(&[0x00; 21]);
    assert_eq!(
        engine.validate_cbor(&too_many),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::MaxItemsExceeded
        ))
    );
    let mut nested_many: Vec<u8> = vec![0x94];
    nested_many.extend_from_slice(&[0x00; 20]);
    assert_eq!(
        engine.validate_cbor(&nested_many),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::MaxItemsExceeded
        ))
    );

    let mut cfg_det: CborCodecConfig = CborCodecConfig::default();
    let _: &mut CborCodecConfig = cfg_det
        .set_require_deterministic(true)
        .set_tag_policy(CborTagPolicy::AllowList)
        .set_tag_list(vec![32, 1, 1]);
    let det_engine: CborCodecEngine = CborCodecEngine::new(cfg_det).unwrap();
    assert_eq!(
        det_engine.validate_cbor(&[0x18, 0x05]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::NonCanonicalEncoding
        ))
    );
    assert_eq!(
        det_engine.validate_cbor(&[0x19, 0x00, 0xFF]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::NonCanonicalEncoding
        ))
    );
    assert_eq!(
        det_engine.validate_cbor(&[0x1A, 0x00, 0x00, 0xFF, 0xFF]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::NonCanonicalEncoding
        ))
    );
    assert_eq!(
        det_engine.validate_cbor(&[0x1B, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::NonCanonicalEncoding
        ))
    );
    assert_eq!(
        det_engine.validate_cbor(&[0x9F, 0xFF]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::IndefiniteLengthDisallowed
        ))
    );
    let tag_report: CborValidationReport = det_engine.validate_cbor(&[0xC1, 0x18, 0x64]).unwrap();
    assert_eq!(tag_report.get_tag_count(), 1);
    assert_eq!(tag_report.get_byte_len(), 3);
    assert!(tag_report.get_is_deterministic());
    assert_eq!(
        det_engine.validate_cbor(&[0xC2, 0x01]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::DisallowedTag
        ))
    );

    let mut cfg_deny_tags: CborCodecConfig = CborCodecConfig::default();
    let _: &mut CborCodecConfig = cfg_deny_tags
        .set_tag_policy(CborTagPolicy::DenyList)
        .set_tag_list(vec![99]);
    let deny_engine: CborCodecEngine = CborCodecEngine::new(cfg_deny_tags).unwrap();
    assert!(deny_engine.validate_cbor(&[0xC1, 0x01]).is_ok());
    assert_eq!(
        deny_engine.validate_cbor(&[0xD8, 99, 0x01]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::DisallowedTag
        ))
    );

    let mut cfg_deny_all: CborCodecConfig = CborCodecConfig::default();
    let _: &mut CborCodecConfig = cfg_deny_all.set_tag_policy(CborTagPolicy::DenyAll);
    let deny_all_engine: CborCodecEngine = CborCodecEngine::new(cfg_deny_all).unwrap();
    assert_eq!(
        deny_all_engine.validate_cbor(&[0xC0, 0x60]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::DisallowedTag
        ))
    );
}

#[test]
fn test_cbor_json_roundtrip_and_transcode_edges() {
    let mut cfg: CborCodecConfig = CborCodecConfig::default();
    let _: &mut CborCodecConfig = cfg.set_require_deterministic(true);
    let det_engine: CborCodecEngine = CborCodecEngine::new(cfg).unwrap();

    let json_sample: &[u8] =
        br#"{"zz":1,"a":[-0,-1,-100,0,25,300,70000,5000000000,1.5,1e2,true,false,null,[],{}],"esc":"\"\\\/\b\f\n\r\t\u0001\u0041\uD83D\uDE00\u00e9"}"#;
    let cbor: Vec<u8> = det_engine.json_to_cbor(json_sample).unwrap();
    let report: CborValidationReport = det_engine.validate_cbor(&cbor).unwrap();
    assert!(report.get_is_deterministic());
    let roundtrip_json: Vec<u8> = det_engine.cbor_to_json(&cbor).unwrap();
    let roundtrip_str: &str = from_utf8(&roundtrip_json).unwrap();
    assert!(roundtrip_str.starts_with(r#"{"a":["#));
    assert!(roundtrip_str.contains(r#""zz":1"#));
    assert!(roundtrip_str.contains(r#"\u0001"#));

    let flex_engine: CborCodecEngine = CborCodecEngine::new(CborCodecConfig::default()).unwrap();
    let cbor_flex: Vec<u8> = flex_engine.json_to_cbor(br#"{"b":1,"a":2}"#).unwrap();
    assert_eq!(
        flex_engine.cbor_to_json(&cbor_flex).unwrap(),
        br#"{"b":1,"a":2}"#
    );

    let cbor_all_types: Vec<u8> = vec![
        0x9F, 0x40, 0x41, b'A', 0x42, b'A', b'B', 0x43, b'A', b'B', b'C', 0x5F, 0x41, b'X', 0xFF,
        0x7F, 0x61, b'h', 0x61, b'i', 0xFF, 0xBF, 0x61, b'k', 0xF7, 0x61, b'm', 0xC0, 0x61, b't',
        0xFF, 0xF9, 0x3C, 0x00, 0xF9, 0x00, 0x01, 0xF9, 0x80, 0x00, 0xFA, 0x3F, 0xC0, 0x00, 0x00,
        0xFB, 0x40, 0x09, 0x21, 0xFB, 0x54, 0x44, 0x2D, 0x18, 0xA0, 0x80, 0xFF,
    ];
    let json_all: Vec<u8> = flex_engine.cbor_to_json(&cbor_all_types).unwrap();
    let json_all_str: &str = from_utf8(&json_all).unwrap();
    assert!(json_all_str.contains(r#""hi""#));
    assert!(json_all_str.contains(r#""k":null"#));
    assert!(json_all_str.contains("1.5"));

    assert_eq!(
        flex_engine.cbor_to_json(&[0xA1, 0x01, 0x02]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::TranscodeUnsupported
        ))
    );
    assert_eq!(
        flex_engine.cbor_to_json(&[0xF9, 0x7C, 0x00]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::TranscodeUnsupported
        ))
    );
    assert_eq!(
        flex_engine.cbor_to_json(&[0xF9, 0x7E, 0x00]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::TranscodeUnsupported
        ))
    );
    assert_eq!(
        flex_engine.cbor_to_json(&[0xFA, 0x7F, 0x80, 0x00, 0x00]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::TranscodeUnsupported
        ))
    );
    assert_eq!(
        flex_engine.cbor_to_json(&[0xFB, 0x7F, 0xF0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::TranscodeUnsupported
        ))
    );
    assert_eq!(
        flex_engine.cbor_to_json(&[0xF8, 0x20]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::TranscodeUnsupported
        ))
    );

    let mut small_cfg: CborCodecConfig = CborCodecConfig::default();
    let _: &mut CborCodecConfig = small_cfg
        .set_max_depth(2)
        .set_max_items(4)
        .set_max_body_bytes(16);
    let small_engine: CborCodecEngine = CborCodecEngine::new(small_cfg).unwrap();
    assert_eq!(
        small_engine.cbor_to_json(&[
            0x6A, b'"', b'"', b'"', b'"', b'"', b'"', b'"', b'"', b'"', b'"'
        ]),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::MaxBodyBytesExceeded
        ))
    );
    assert_eq!(
        small_engine.json_to_cbor(b"12345678901234567"),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::MaxBodyBytesExceeded
        ))
    );
    assert_eq!(
        small_engine.json_to_cbor(b"[[[]]]"),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::MaxDepthExceeded
        ))
    );
    assert_eq!(
        small_engine.json_to_cbor(br#"{"a":{"b":{"c":1}}}"#),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::MaxBodyBytesExceeded
        ))
    );
    let mut depth_only_cfg: CborCodecConfig = CborCodecConfig::default();
    let _: &mut CborCodecConfig = depth_only_cfg.set_max_depth(2);
    let depth_engine: CborCodecEngine = CborCodecEngine::new(depth_only_cfg).unwrap();
    assert_eq!(
        depth_engine.json_to_cbor(br#"{"a":{"b":{"c":1}}}"#),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::MaxDepthExceeded
        ))
    );
    assert_eq!(
        small_engine.json_to_cbor(b"[1,2,3,4]"),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::MaxItemsExceeded
        ))
    );
    assert_eq!(
        small_engine.json_to_cbor(br#"{"a":1,"b":2}"#),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::MaxItemsExceeded
        ))
    );
    let mut tight_out_cfg: CborCodecConfig = CborCodecConfig::default();
    let _: &mut CborCodecConfig = tight_out_cfg.set_max_body_bytes(6);
    let tight_out_engine: CborCodecEngine = CborCodecEngine::new(tight_out_cfg).unwrap();
    assert_eq!(
        tight_out_engine.json_to_cbor(b"[1.5]"),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::MaxBodyBytesExceeded
        ))
    );
    assert_eq!(
        tight_out_engine.json_to_cbor(b"1.5"),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::MaxBodyBytesExceeded
        ))
    );
    let mut map_out_cfg: CborCodecConfig = CborCodecConfig::default();
    let _: &mut CborCodecConfig = map_out_cfg.set_max_body_bytes(11);
    let map_out_engine: CborCodecEngine = CborCodecEngine::new(map_out_cfg).unwrap();
    assert_eq!(
        map_out_engine.json_to_cbor(br#"{"a":1.5}"#),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::MaxBodyBytesExceeded
        ))
    );

    assert_eq!(parse_hex_u16(b"123"), None);
    assert_eq!(parse_hex_u16(b"123g"), None);
    for bad_json in [
        b"" as &[u8],
        b"nul",
        b"tru",
        b"fals",
        b"x",
        b"\"unterminated",
        b"\"\x01\"",
        b"\"\\",
        b"\"\\x\"",
        b"\"\\u12\"",
        b"\"\\u123g\"",
        b"\"\\uD83D\"",
        b"\"\\uD83D\\u0041\"",
        b"\"\\uDC00\"",
        b"\"bad\xFF\"",
        b"-",
        b"1.",
        b"1e",
        b"1e+",
        b"1e999",
        b"[1 2]",
        b"{1:2}",
        br#"{"a" 1}"#,
        br#"{"a":1 "b":2}"#,
        b"1 2",
    ] {
        assert!(flex_engine.json_to_cbor(bad_json).is_err());
    }
    assert!(flex_engine.json_to_cbor(b"18446744073709551616").is_ok());
    assert!(flex_engine.json_to_cbor(b"-18446744073709551617").is_ok());
    assert!(
        flex_engine
            .json_to_cbor(b"-9999999999999999999999999999999999999999")
            .is_ok()
    );
    assert_eq!(decode_cbor_head(b"", 0), Err(CborViolationKind::Truncated));
    assert_eq!(flex_engine.cbor_to_json(&[0xC1, 0x05]).unwrap(), b"5");
    assert_eq!(
        flex_engine
            .cbor_to_json(&[0xA1, 0xC1, 0x61, b'a', 0x01])
            .unwrap(),
        br#"{"a":1}"#
    );
    assert_eq!(
        flex_engine.cbor_to_json(&[0x9F, 0x01, 0x02, 0xFF]).unwrap(),
        b"[1,2]"
    );
    assert_eq!(
        flex_engine
            .cbor_to_json(&[0xBF, 0x61, b'a', 0x01, 0x61, b'b', 0x02, 0xFF])
            .unwrap(),
        br#"{"a":1,"b":2}"#
    );
    assert!(flex_engine.json_to_cbor(br#""\uD83Dabcdef""#).is_err());
    assert!(flex_engine.json_to_cbor(br#""\uD83D\nabcd""#).is_err());
    assert_eq!(
        json_to_cbor_bytes(b"[1e1,[1e1]]", 4, 32, 12, true),
        Err(CborViolationKind::MaxBodyBytesExceeded)
    );
    assert_eq!(
        json_to_cbor_bytes(br#"{"b":1,"a":2}"#, 4, 32, 64, true).unwrap(),
        vec![0xA2, 0x61, b'a', 0x02, 0x61, b'b', 0x01]
    );
    assert_eq!(
        json_to_cbor_bytes(br#"{"a":1}"#, 4, 1, 64, true),
        Err(CborViolationKind::MaxItemsExceeded)
    );
    assert_eq!(
        json_to_cbor_bytes(br#"{"a":1e1,"b":1e1}"#, 4, 32, 18, true),
        Err(CborViolationKind::MaxBodyBytesExceeded)
    );
    assert_eq!(
        negotiate_accept_format(
            Some("application/cbor; version=1; bare, application/json; q=0.5"),
            true,
            false
        ),
        CborNegotiatedFormat::Cbor
    );
    assert_eq!(
        negotiate_accept_format(
            Some("application/cbor;q=0.3, application/json;q=0.9"),
            true,
            false
        ),
        CborNegotiatedFormat::Json
    );
    assert_eq!(
        negotiate_accept_format(
            Some("application/cbor;q=0, application/json;q=1"),
            true,
            false
        ),
        CborNegotiatedFormat::Json
    );
    assert_eq!(
        negotiate_accept_format(Some("application/json;q=0, */*;q=0.5"), true, false),
        CborNegotiatedFormat::Default
    );
    assert!(matches_segment_prefix("/api", "/api"));
    let mut tie_cfg: CborCodecConfig = CborCodecConfig::default();
    let _: &mut CborCodecConfig = tie_cfg.set_route_rules(vec![
        CborCodecRouteRule::prefix("/api/b", CborCodecMode::BridgeJson),
        CborCodecRouteRule::prefix("/api/a", CborCodecMode::StrictCborOnly),
    ]);
    let tie_engine: CborCodecEngine = CborCodecEngine::new(tie_cfg).unwrap();
    let mut ctx_no_slash: Context = make_ctx(Method::Get, "api/a", HttpVersion::Http1_1);
    assert_eq!(
        tie_engine.process_request_sync(&mut ctx_no_slash),
        Some(Status::Continue)
    );
    assert_eq!(
        flex_engine.json_to_cbor(b"1 2"),
        Err(CborCodecError::CodecViolation(
            CborViolationKind::TrailingBytes
        ))
    );
    let mut big_str_json: Vec<u8> = vec![b'"'];
    big_str_json.extend_from_slice(&[b'a'; 20]);
    big_str_json.push(b'"');
    assert!(flex_engine.json_to_cbor(&big_str_json).is_ok());
}

#[tokio::test]
async fn test_request_response_pipeline_and_wire_frames() {
    let bridge: CborCodecEngine = CborCodecEngine::from_preset(CborCodecPreset::ApiBridge);
    let cbor_body: Vec<u8> = bridge.json_to_cbor(br#"{"msg":"hi"}"#).unwrap();

    let mut ctx: Context = make_ctx(Method::Post, "/api/echo", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx, "content-type", "application/cbor");
    set_req_hdr(&mut ctx, "accept", "application/cbor");
    let _: &mut Request = ctx.get_mut_request().set_body(cbor_body.clone());
    assert_eq!(
        bridge.process_request_sync(&mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(ctx.get_request().get_body().as_slice(), br#"{"msg":"hi"}"#);
    assert_eq!(
        find_request_header_value(ctx.get_request().get_headers(), HEADER_CONTENT_TYPE_LOWER),
        Some(MEDIA_TYPE_JSON)
    );
    let summary_req: CborCodecSummary = CborCodecPlugin::summary(&ctx).unwrap();
    assert_eq!(
        summary_req.get_decision(),
        CborCodecDecision::DecodedCborToJson
    );
    assert!(summary_req.get_request_decoded_to_json());

    let _: &mut Response = ctx
        .get_mut_response()
        .set_header(CONTENT_TYPE, MEDIA_TYPE_JSON)
        .set_body(br#"{"ok":true}"#);
    let summary_resp: CborCodecSummary = bridge.evaluate_response(&mut ctx);
    assert_eq!(
        summary_resp.get_decision(),
        CborCodecDecision::EncodedJsonToCbor
    );
    assert!(summary_resp.get_response_encoded_to_cbor());
    assert_eq!(
        find_response_header_value(ctx.get_response().get_headers(), HEADER_CONTENT_TYPE_LOWER),
        Some(MEDIA_TYPE_CBOR)
    );
    assert_eq!(
        find_response_header_value(ctx.get_response().get_headers(), HEADER_VARY_LOWER),
        Some("Accept")
    );
    assert_eq!(
        find_response_header_value(ctx.get_response().get_headers(), HEADER_CBOR_CODEC_LOWER),
        Some(CODEC_STATUS_ENCODED_TO_CBOR)
    );
    assert_eq!(
        bridge.cbor_to_json(ctx.get_response().get_body()).unwrap(),
        br#"{"ok":true}"#
    );

    let mut ctx_bad_resp_json: Context = make_ctx(Method::Get, "/api/data", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx_bad_resp_json, "accept", "application/cbor");
    assert_eq!(
        bridge.process_request_sync(&mut ctx_bad_resp_json),
        Some(Status::Continue)
    );
    let _: &mut Response = ctx_bad_resp_json
        .get_mut_response()
        .set_header(CONTENT_TYPE, MEDIA_TYPE_JSON)
        .set_body(b"{bad");
    let skipped_sum: CborCodecSummary = bridge.evaluate_response(&mut ctx_bad_resp_json);
    assert_eq!(
        skipped_sum.try_get_violation(),
        Some(CborViolationKind::InvalidJson)
    );

    let mut ctx_gzip_resp: Context = make_ctx(Method::Get, "/api/data", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx_gzip_resp, "accept", "application/cbor");
    assert_eq!(
        bridge.process_request_sync(&mut ctx_gzip_resp),
        Some(Status::Continue)
    );
    let _: &mut Response = ctx_gzip_resp
        .get_mut_response()
        .set_header(CONTENT_TYPE, MEDIA_TYPE_JSON)
        .set_header("content-encoding", "gzip")
        .set_body(b"{}");
    let gzip_sum: CborCodecSummary = bridge.evaluate_response(&mut ctx_gzip_resp);
    assert!(!gzip_sum.get_response_encoded_to_cbor());

    let mut ctx_exempt: Context = make_ctx(Method::Get, "/healthz", HttpVersion::Http1_1);
    assert_eq!(
        bridge.process_request_sync(&mut ctx_exempt),
        Some(Status::Continue)
    );
    let exempt_resp: CborCodecSummary = bridge.evaluate_response(&mut ctx_exempt);
    assert_eq!(
        exempt_resp.get_decision(),
        CborCodecDecision::BypassExemptRoute
    );

    let mut ctx_manual: Context = make_ctx(Method::Post, "/api/echo", HttpVersion::Http1_1);
    CborCodecPlugin::bypass_request(&mut ctx_manual);
    assert_eq!(
        bridge.process_request_sync(&mut ctx_manual),
        Some(Status::Continue)
    );
    assert_eq!(
        CborCodecPlugin::summary(&ctx_manual)
            .unwrap()
            .get_decision(),
        CborCodecDecision::BypassManual
    );

    let mut disabled_cfg: CborCodecConfig = CborCodecConfig::default();
    let _: &mut CborCodecConfig = disabled_cfg
        .set_enabled(false)
        .set_emit_diagnostic_header(false);
    let disabled_engine: CborCodecEngine = CborCodecEngine::new(disabled_cfg).unwrap();
    let mut ctx_dis: Context = make_ctx(Method::Get, "/", HttpVersion::Http1_1);
    assert_eq!(
        disabled_engine.process_request_sync(&mut ctx_dis),
        Some(Status::Continue)
    );
    let dis_sum: CborCodecSummary = disabled_engine.evaluate_response(&mut ctx_dis);
    assert_eq!(dis_sum.get_decision(), CborCodecDecision::BypassDisabled);
    assert_eq!(disabled_engine.stats().get_bypass_disabled(), 1);

    let passthrough: CborCodecEngine =
        CborCodecEngine::from_preset(CborCodecPreset::PassthroughValidate);
    let mut ctx_pt: Context = make_ctx(Method::Post, "/cbor", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx_pt, "content-type", "application/cbor");
    let _: &mut Request = ctx_pt.get_mut_request().set_body(cbor_body.clone());
    assert_eq!(
        passthrough.process_request_sync(&mut ctx_pt),
        Some(Status::Continue)
    );
    assert_eq!(ctx_pt.get_request().get_body(), &cbor_body);
    let pt_resp: CborCodecSummary = passthrough.evaluate_response(&mut ctx_pt);
    assert_eq!(pt_resp.get_decision(), CborCodecDecision::ValidatedCbor);

    let monitor: CborCodecEngine = CborCodecEngine::from_preset(CborCodecPreset::MonitorAudit);
    let mut ctx_m_406: Context = make_ctx(Method::Get, "/m", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx_m_406, "accept", "text/html");
    assert_eq!(
        monitor.process_request_sync(&mut ctx_m_406),
        Some(Status::Continue)
    );
    assert_eq!(
        CborCodecPlugin::summary(&ctx_m_406).unwrap().get_decision(),
        CborCodecDecision::MonitorViolation
    );

    let mut ctx_m_bad: Context = make_ctx(Method::Post, "/m", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx_m_bad, "content-type", "application/cbor");
    let _: &mut Request = ctx_m_bad.get_mut_request().set_body(vec![0xFF]);
    assert_eq!(
        monitor.process_request_sync(&mut ctx_m_bad),
        Some(Status::Continue)
    );

    let mut monitor_strict_cfg: CborCodecConfig = CborCodecConfig::strict_iot();
    let _: &mut CborCodecConfig = monitor_strict_cfg.set_monitor_only(true);
    let monitor_strict: CborCodecEngine = CborCodecEngine::new(monitor_strict_cfg).unwrap();
    let mut ctx_m_415: Context = make_ctx(Method::Post, "/iot", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx_m_415, "content-type", "application/json");
    let _: &mut Request = ctx_m_415.get_mut_request().set_body(b"{}".to_vec());
    assert_eq!(
        monitor_strict.process_request_sync(&mut ctx_m_415),
        Some(Status::Continue)
    );
    assert_eq!(monitor_strict.stats().get_monitor_only_violations(), 1);

    let mut monitor_bridge_cfg: CborCodecConfig = CborCodecConfig::api_bridge();
    let _: &mut CborCodecConfig = monitor_bridge_cfg.set_monitor_only(true);
    let monitor_bridge: CborCodecEngine = CborCodecEngine::new(monitor_bridge_cfg).unwrap();
    let mut ctx_m_valid: Context = make_ctx(Method::Post, "/api/m", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx_m_valid, "content-type", "application/cbor");
    set_req_hdr(&mut ctx_m_valid, "accept", "application/cbor");
    let _: &mut Request = ctx_m_valid.get_mut_request().set_body(cbor_body.clone());
    assert_eq!(
        monitor_bridge.process_request_sync(&mut ctx_m_valid),
        Some(Status::Continue)
    );
    assert_eq!(
        CborCodecPlugin::summary(&ctx_m_valid)
            .unwrap()
            .get_decision(),
        CborCodecDecision::ValidatedCbor
    );
    let _: &mut Response = ctx_m_valid
        .get_mut_response()
        .set_header(CONTENT_TYPE, MEDIA_TYPE_JSON)
        .set_body(b"{}");
    let mb_resp: CborCodecSummary = monitor_bridge.evaluate_response(&mut ctx_m_valid);
    assert!(!mb_resp.get_response_encoded_to_cbor());

    let mut pt_enc_cfg: CborCodecConfig = CborCodecConfig::passthrough_validate();
    let _: &mut CborCodecConfig = pt_enc_cfg
        .set_encode_response_to_cbor(true)
        .set_emit_vary_accept(true);
    let pt_enc: CborCodecEngine = CborCodecEngine::new(pt_enc_cfg).unwrap();
    let mut ctx_pt_enc: Context = make_ctx(Method::Get, "/pt", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx_pt_enc, "accept", "application/cbor");
    assert_eq!(
        pt_enc.process_request_sync(&mut ctx_pt_enc),
        Some(Status::Continue)
    );
    let _: &mut Response = ctx_pt_enc
        .get_mut_response()
        .set_header(CONTENT_TYPE, MEDIA_TYPE_JSON)
        .set_body(b"{}");
    assert!(
        !pt_enc
            .evaluate_response(&mut ctx_pt_enc)
            .get_response_encoded_to_cbor()
    );

    let mut no_dec_cfg: CborCodecConfig = CborCodecConfig::api_bridge();
    let _: &mut CborCodecConfig = no_dec_cfg.set_decode_request_to_json(false);
    let no_dec: CborCodecEngine = CborCodecEngine::new(no_dec_cfg).unwrap();
    let mut ctx_no_dec: Context = make_ctx(Method::Post, "/api/nd", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx_no_dec, "content-type", "application/cbor");
    let _: &mut Request = ctx_no_dec.get_mut_request().set_body(cbor_body.clone());
    assert_eq!(
        no_dec.process_request_sync(&mut ctx_no_dec),
        Some(Status::Continue)
    );
    assert_eq!(
        CborCodecPlugin::summary(&ctx_no_dec)
            .unwrap()
            .get_decision(),
        CborCodecDecision::ValidatedCbor
    );

    let mut ctx_non_json_resp: Context = make_ctx(Method::Get, "/api/txt", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx_non_json_resp, "accept", "application/cbor");
    assert_eq!(
        bridge.process_request_sync(&mut ctx_non_json_resp),
        Some(Status::Continue)
    );
    let _: &mut Response = ctx_non_json_resp
        .get_mut_response()
        .set_header(CONTENT_TYPE, "text/plain")
        .set_body(b"hello");
    assert!(
        !bridge
            .evaluate_response(&mut ctx_non_json_resp)
            .get_response_encoded_to_cbor()
    );

    let mut ctx_empty_json_resp: Context =
        make_ctx(Method::Get, "/api/empty", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx_empty_json_resp, "accept", "application/cbor");
    assert_eq!(
        bridge.process_request_sync(&mut ctx_empty_json_resp),
        Some(Status::Continue)
    );
    let _: &mut Response = ctx_empty_json_resp
        .get_mut_response()
        .set_header(CONTENT_TYPE, MEDIA_TYPE_JSON);
    assert!(
        !bridge
            .evaluate_response(&mut ctx_empty_json_resp)
            .get_response_encoded_to_cbor()
    );

    let mut ctx_no_req_summary: Context = make_ctx(Method::Get, "/api/fresh", HttpVersion::Http1_1);
    assert_eq!(
        bridge
            .evaluate_response(&mut ctx_no_req_summary)
            .get_status_label(),
        ""
    );

    let mut ctx_dis_empty: Context = make_ctx(Method::Get, "/dis", HttpVersion::Http1_1);
    let mut dis_diag_cfg: CborCodecConfig = CborCodecConfig::default();
    let _: &mut CborCodecConfig = dis_diag_cfg.set_enabled(false);
    let dis_diag_engine: CborCodecEngine = CborCodecEngine::new(dis_diag_cfg).unwrap();
    assert_eq!(
        dis_diag_engine
            .evaluate_response(&mut ctx_dis_empty)
            .get_status_label(),
        ""
    );

    let mut no_hdr_cfg: CborCodecConfig = CborCodecConfig::strict_iot();
    let _: &mut CborCodecConfig = no_hdr_cfg
        .set_emit_vary_accept(false)
        .set_emit_diagnostic_header(false);
    let no_hdr_engine: CborCodecEngine = CborCodecEngine::new(no_hdr_cfg).unwrap();
    let (mut h2_stream, mut h2_client): (Stream, TcpStream) = make_connected_stream().await;
    let mut ctx_h2_no_hdr: Context = make_ctx(Method::Get, "/iot", HttpVersion::Http2);
    set_req_hdr(&mut ctx_h2_no_hdr, "accept", "text/plain");
    assert_eq!(
        no_hdr_engine
            .process_request_async(&mut h2_stream, &mut ctx_h2_no_hdr)
            .await,
        Status::Reject
    );
    drop(h2_stream);
    let mut h2_wire: Vec<u8> = Vec::new();
    let _: usize = h2_client.read_to_end(&mut h2_wire).await.unwrap();
    assert!(String::from_utf8_lossy(&h2_wire).contains("406"));
    assert!(
        no_hdr_engine
            .evaluate_response(&mut ctx_h2_no_hdr)
            .get_blocked()
    );

    let mut ctx_no_hdr_ok: Context = make_ctx(Method::Get, "/iot", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx_no_hdr_ok, "accept", "application/cbor");
    assert_eq!(
        no_hdr_engine.process_request_sync(&mut ctx_no_hdr_ok),
        Some(Status::Continue)
    );
    let _: CborCodecSummary = no_hdr_engine.evaluate_response(&mut ctx_no_hdr_ok);
    assert_eq!(
        find_response_header_value(
            ctx_no_hdr_ok.get_response().get_headers(),
            HEADER_CBOR_CODEC_LOWER
        ),
        None
    );

    let strict: CborCodecEngine = CborCodecEngine::from_preset(CborCodecPreset::StrictIot);
    let mut ctx_strict_empty: Context = make_ctx(Method::Get, "/iot", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx_strict_empty, "content-type", "application/cbor");
    set_req_hdr(&mut ctx_strict_empty, "accept", "application/cbor");
    assert_eq!(
        strict.process_request_sync(&mut ctx_strict_empty),
        Some(Status::Continue)
    );

    async fn assert_strict_reject(
        strict: &CborCodecEngine,
        method: Method,
        version: HttpVersion,
        headers: (Option<&str>, Option<&str>),
        body: Vec<u8>,
        expected_fragment: &str,
    ) {
        let (mut stream, mut client): (Stream, TcpStream) = make_connected_stream().await;
        let mut rctx: Context = make_ctx(method, "/iot/v1", version);
        if let Some(ct_val) = headers.0 {
            set_req_hdr(&mut rctx, "content-type", ct_val);
        }
        if let Some(acc_val) = headers.1 {
            set_req_hdr(&mut rctx, "accept", acc_val);
        }
        let _: &mut Request = rctx.get_mut_request().set_body(body);
        assert_eq!(strict.process_request_sync(&mut rctx), None);
        assert_eq!(
            strict.process_request_async(&mut stream, &mut rctx).await,
            Status::Reject
        );
        drop(stream);
        let mut wire: Vec<u8> = Vec::new();
        let _: usize = client.read_to_end(&mut wire).await.unwrap();
        let wire_str: String = String::from_utf8_lossy(&wire).into_owned();
        assert!(wire_str.contains(expected_fragment), "got: {wire_str}");
    }

    assert_strict_reject(
        &strict,
        Method::Post,
        HttpVersion::Http1_1,
        (Some("application/cbor"), Some("application/cbor")),
        vec![0xFF],
        "400 Bad Request",
    )
    .await;
    assert_strict_reject(
        &strict,
        Method::Head,
        HttpVersion::Http1_1,
        (Some("application/cbor"), Some("application/cbor")),
        vec![0xFF],
        "400 Bad Request",
    )
    .await;
    assert_strict_reject(
        &strict,
        Method::Get,
        HttpVersion::Http1_1,
        (None, Some("text/plain")),
        Vec::new(),
        "406 Not Acceptable",
    )
    .await;
    assert_strict_reject(
        &strict,
        Method::Head,
        HttpVersion::Http1_1,
        (None, Some("text/plain")),
        Vec::new(),
        "406 Not Acceptable",
    )
    .await;
    assert_strict_reject(
        &strict,
        Method::Post,
        HttpVersion::Http1_1,
        (Some("application/cbor"), Some("application/cbor")),
        vec![0u8; IOT_MAX_BODY_BYTES + 1],
        "413 Payload Too Large",
    )
    .await;
    assert_strict_reject(
        &strict,
        Method::Head,
        HttpVersion::Http1_1,
        (Some("application/cbor"), Some("application/cbor")),
        vec![0u8; IOT_MAX_BODY_BYTES + 1],
        "413 Payload Too Large",
    )
    .await;
    assert_strict_reject(
        &strict,
        Method::Post,
        HttpVersion::Http1_1,
        (Some("application/json"), Some("application/cbor")),
        b"{}".to_vec(),
        "415 Unsupported Media Type",
    )
    .await;
    assert_strict_reject(
        &strict,
        Method::Head,
        HttpVersion::Http1_1,
        (Some("application/json"), Some("application/cbor")),
        b"{}".to_vec(),
        "415 Unsupported Media Type",
    )
    .await;
    assert_strict_reject(
        &strict,
        Method::Post,
        HttpVersion::Http2,
        (Some("application/cbor"), Some("application/cbor")),
        vec![0xFF],
        "400",
    )
    .await;
    assert_strict_reject(
        &strict,
        Method::Get,
        HttpVersion::Http2,
        (None, Some("text/plain")),
        Vec::new(),
        "406",
    )
    .await;
    assert_strict_reject(
        &strict,
        Method::Post,
        HttpVersion::Http2,
        (Some("application/cbor"), Some("application/cbor")),
        vec![0u8; IOT_MAX_BODY_BYTES + 1],
        "413",
    )
    .await;
    assert_strict_reject(
        &strict,
        Method::Head,
        HttpVersion::Http2,
        (Some("application/json"), Some("application/cbor")),
        b"{}".to_vec(),
        "415",
    )
    .await;

    let (mut stream_direct, mut client_direct): (Stream, TcpStream) = make_connected_stream().await;
    let mut ctx_direct_reject: Context = make_ctx(Method::Post, "/iot/v1", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx_direct_reject, "content-type", "application/json");
    assert_eq!(
        strict
            .process_request_async(&mut stream_direct, &mut ctx_direct_reject)
            .await,
        Status::Reject
    );
    drop(stream_direct);
    let mut wire_direct: Vec<u8> = Vec::new();
    let _: usize = client_direct.read_to_end(&mut wire_direct).await.unwrap();
    assert!(String::from_utf8_lossy(&wire_direct).contains("415"));

    let (mut stream_ok, _client_ok): (Stream, TcpStream) = make_connected_stream().await;
    let mut ctx_direct_ok: Context = make_ctx(Method::Get, "/healthz", HttpVersion::Http1_1);
    assert_eq!(
        strict
            .process_request_async(&mut stream_ok, &mut ctx_direct_ok)
            .await,
        Status::Continue
    );

    let mut small_bridge_cfg: CborCodecConfig = CborCodecConfig::api_bridge();
    let _: &mut CborCodecConfig = small_bridge_cfg.set_max_body_bytes(10);
    let small_bridge: CborCodecEngine = CborCodecEngine::new(small_bridge_cfg).unwrap();
    let mut ctx_expand: Context = make_ctx(Method::Post, "/api/e", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx_expand, "content-type", "application/cbor");
    let _: &mut Request = ctx_expand
        .get_mut_request()
        .set_body(vec![0x66, b'"', b'"', b'"', b'"', b'"', b'"']);
    assert_eq!(small_bridge.process_request_sync(&mut ctx_expand), None);
    assert_eq!(
        CborCodecPlugin::summary(&ctx_expand)
            .unwrap()
            .get_decision(),
        CborCodecDecision::RejectedTooLarge
    );

    let mut ctx_unsup: Context = make_ctx(Method::Post, "/api/e", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx_unsup, "content-type", "application/cbor");
    let _: &mut Request = ctx_unsup.get_mut_request().set_body(vec![0xA1, 0x01, 0x02]);
    assert_eq!(small_bridge.process_request_sync(&mut ctx_unsup), None);
    assert_eq!(
        CborCodecPlugin::summary(&ctx_unsup).unwrap().get_decision(),
        CborCodecDecision::RejectedBadCbor
    );

    let stats_before: CborCodecStats = strict.stats();
    assert!(stats_before.get_total_requests() > 0);
    strict.reset_stats();
    assert_eq!(strict.stats(), CborCodecStats::default());

    let bridge_stats: CborCodecStats = bridge.stats();
    assert!(bridge_stats.get_decoded_cbor_to_json() >= 1);
    assert!(bridge_stats.get_encoded_json_to_cbor() >= 1);
    assert!(bridge_stats.get_response_encode_skipped() >= 1);
}

#[tokio::test]
async fn test_global_plugin_lifecycle_and_hooks() {
    let (mut stream, _client): (Stream, TcpStream) = make_connected_stream().await;
    let mut ctx: Context = make_ctx(Method::Get, "/uninit", HttpVersion::Http1_1);

    assert!(CborCodecPlugin::engine().is_none());
    assert_eq!(CborCodecPlugin::stats(), CborCodecStats::default());
    assert_eq!(
        CborCodecRequestHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        CborCodecRequestHook::new(&mut stream, &mut ctx)
            .await
            .handle(&mut stream, &mut ctx)
            .await,
        Status::Continue
    );
    assert_eq!(
        CborCodecResponseHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        CborCodecResponseHook::new(&mut stream, &mut ctx)
            .await
            .handle(&mut stream, &mut ctx)
            .await,
        Status::Continue
    );

    let mut invalid_cfg: CborCodecConfig = CborCodecConfig::default();
    let _: &mut CborCodecConfig = invalid_cfg.set_max_items(0);
    assert!(CborCodecPlugin::init(invalid_cfg).is_err());

    let installed: CborCodecEngine =
        CborCodecPlugin::init_preset(CborCodecPreset::ApiBridge).unwrap();
    assert!(CborCodecPlugin::engine().is_some());
    assert_eq!(
        CborCodecPlugin::init(CborCodecConfig::default()).err(),
        Some(CborCodecError::AlreadyInitialized)
    );
    assert_eq!(
        CborCodecPlugin::init_preset(CborCodecPreset::StrictIot).err(),
        Some(CborCodecError::AlreadyInitialized)
    );

    let cbor_req: Vec<u8> = installed.json_to_cbor(br#"{"k":42}"#).unwrap();
    let mut ctx_hook: Context = make_ctx(Method::Post, "/items", HttpVersion::Http1_1);
    set_req_hdr(&mut ctx_hook, "content-type", "application/cbor");
    set_req_hdr(&mut ctx_hook, "accept", "application/cbor");
    let _: &mut Request = ctx_hook.get_mut_request().set_body(cbor_req);

    assert_eq!(
        CborCodecRequestHook::try_handle_sync(&mut stream, &mut ctx_hook),
        Some(Status::Continue)
    );
    let _: &mut Response = ctx_hook
        .get_mut_response()
        .set_header(CONTENT_TYPE, MEDIA_TYPE_JSON)
        .set_body(br#"{"id":42}"#);
    assert_eq!(
        CborCodecResponseHook::try_handle_sync(&mut stream, &mut ctx_hook),
        Some(Status::Continue)
    );
    assert_eq!(
        find_response_header_value(
            ctx_hook.get_response().get_headers(),
            HEADER_CONTENT_TYPE_LOWER
        ),
        Some(MEDIA_TYPE_CBOR)
    );

    let mut ctx_async: Context = make_ctx(Method::Get, "/items", HttpVersion::Http1_1);
    assert_eq!(
        CborCodecRequestHook::new(&mut stream, &mut ctx_async)
            .await
            .handle(&mut stream, &mut ctx_async)
            .await,
        Status::Continue
    );
    assert_eq!(
        CborCodecResponseHook::new(&mut stream, &mut ctx_async)
            .await
            .handle(&mut stream, &mut ctx_async)
            .await,
        Status::Continue
    );
    assert!(CborCodecPlugin::stats().get_total_requests() >= 2);
}
