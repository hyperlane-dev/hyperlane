use super::*;

async fn make_test_stream() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (server_res, client_res): (io::Result<(TcpStream, SocketAddr)>, io::Result<TcpStream>) =
        tokio::join!(listener.accept(), TcpStream::connect(addr));
    let (server_tcp, _): (TcpStream, SocketAddr) = server_res.unwrap();
    let client_tcp: TcpStream = client_res.unwrap();
    (
        Stream::new(server_tcp, RequestConfig::default(), false),
        client_tcp,
    )
}

fn set_req_hdr(req: &mut Request, k: &str, v: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(v.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(k.to_owned(), dq);
}

fn set_resp_hdr(resp: &mut Response, k: &str, v: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(v.to_owned());
    let _: Option<VecDeque<String>> = resp.get_mut_headers().insert(k.to_owned(), dq);
}

fn inflate_req_headers(req: &mut Request) {
    for i in 0..24usize {
        set_req_hdr(req, &format!("x-pad-{i}"), "v");
    }
}

fn inflate_resp_headers(resp: &mut Response) {
    for i in 0..24usize {
        set_resp_hdr(resp, &format!("x-pad-{i}"), "v");
    }
}

fn inflate_attrs(ctx: &mut Context) {
    for i in 0..24usize {
        let _: Option<ArcAnySendSync> = ctx
            .get_mut_attributes()
            .insert(format!("pad-{i}"), Arc::new(i));
    }
}

#[test]
fn test_simd_helpers_header_negotiation_and_vary_merging() {
    assert_eq!(find_byte_simd(b"abc", b'b'), Some(1));
    assert_eq!(find_byte_simd(b"abc", b'z'), None);
    assert_eq!(find_byte_simd(b"01234567", b'0'), Some(0));
    assert_eq!(find_byte_simd(b"01234567", b'7'), Some(7));
    assert_eq!(find_byte_simd(b"01234567", b'z'), None);
    assert_eq!(find_byte_simd(b"0123456789ab", b'a'), Some(10));
    assert_eq!(find_byte_simd(b"0123456789ab", b'z'), None);
    assert_eq!(find_byte_simd(b"0123456789abcdef", b'f'), Some(15));
    assert_eq!(find_byte_simd(b"0123456789abcdef", b'z'), None);
    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789abcdefX", b'X'),
        Some(32)
    );
    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789abcdef", b'X'),
        None
    );

    assert_eq!(trim_ows(b" \t hello \t "), b"hello");
    assert_eq!(trim_ows(b"   "), b"");
    assert!(is_valid_header_value("application/msgpack; charset=utf-8"));
    assert!(is_valid_header_value("a\tb"));
    assert!(!is_valid_header_value(""));
    assert!(!is_valid_header_value("bad\r\nheader"));
    assert!(!is_valid_header_value("bad\x7fval"));

    assert_eq!(normalize_route_prefix("/").unwrap(), "/");
    assert_eq!(normalize_route_prefix("///").unwrap(), "/");
    assert_eq!(normalize_route_prefix("/rpc/v1/").unwrap(), "/rpc/v1");
    assert!(normalize_route_prefix("").is_err());
    assert!(normalize_route_prefix("rpc").is_err());
    assert!(normalize_route_prefix("/bad path").is_err());

    assert!(matches_segment_prefix("/anything", "/"));
    assert!(matches_segment_prefix("/rpc", "/rpc"));
    assert!(matches_segment_prefix("/rpc/call", "/rpc"));
    assert!(!matches_segment_prefix("/r", "/rpc"));
    assert!(!matches_segment_prefix("/rpc2", "/rpc"));
    assert!(!matches_segment_prefix("/rpx", "/rpc"));
    assert!(!matches_segment_prefix("/abc", "/rpc"));
    assert_eq!(path_mix_bit(b"/a", 2), usize::from(b'a'));
    assert_eq!(
        path_mix_bit(b"/ab", 3),
        (usize::from(b'a') * 31 + usize::from(b'b')) & 0xFF
    );

    assert_eq!(
        classify_content_type("application/msgpack"),
        MediaKind::MsgPack
    );
    assert_eq!(
        classify_content_type("APPLICATION/X-MSGPACK; v=1"),
        MediaKind::MsgPack
    );
    assert_eq!(
        classify_content_type("application/vnd.msgpack"),
        MediaKind::MsgPack
    );
    assert_eq!(
        classify_content_type("application/json; charset=utf-8"),
        MediaKind::Json
    );
    assert_eq!(classify_content_type("text/plain"), MediaKind::Other);

    assert_eq!(parse_q_number(b""), 0);
    assert_eq!(parse_q_number(b"1"), 1000);
    assert_eq!(parse_q_number(b"1.000"), 1000);
    assert_eq!(parse_q_number(b"1.5"), 0);
    assert_eq!(parse_q_number(b"2"), 0);
    assert_eq!(parse_q_number(b"0"), 0);
    assert_eq!(parse_q_number(b"0x"), 0);
    assert_eq!(parse_q_number(b"0.1234"), 0);
    assert_eq!(parse_q_number(b"0.7a"), 0);
    assert_eq!(parse_q_number(b"0.85"), 850);
    assert_eq!(parse_accept_q(b"level=1; Q=0.5"), 500);
    assert_eq!(parse_accept_q(b"level=1"), 1000);

    let mut accept_mp: VecDeque<String> = VecDeque::new();
    accept_mp.push_back(", application/json;q=0.5, application/msgpack;q=0.9, application/x-msgpack;q=0.4, application/vnd.msgpack;q=0.8".to_owned());
    assert_eq!(
        negotiate_accept_values(&accept_mp),
        MsgPackAcceptPreference::PreferMsgPack
    );

    let mut accept_json: VecDeque<String> = VecDeque::new();
    accept_json.push_back("application/json, application/msgpack;q=0.5".to_owned());
    assert_eq!(
        negotiate_accept_values(&accept_json),
        MsgPackAcceptPreference::PreferJson
    );

    let mut accept_wild: VecDeque<String> = VecDeque::new();
    accept_wild.push_back("application/*;q=0.8, */*;q=0.5".to_owned());
    assert_eq!(
        negotiate_accept_values(&accept_wild),
        MsgPackAcceptPreference::Default
    );

    let mut accept_na: VecDeque<String> = VecDeque::new();
    accept_na.push_back("text/html, application/msgpack;q=0".to_owned());
    assert_eq!(
        negotiate_accept_values(&accept_na),
        MsgPackAcceptPreference::NotAcceptable
    );

    let mut req: Request = Request::default();
    assert!(find_req_header_vals(req.get_headers(), CONTENT_TYPE).is_none());
    upsert_req_header(req.get_mut_headers(), CONTENT_TYPE, MIME_APPLICATION_JSON);
    upsert_req_header(req.get_mut_headers(), CONTENT_TYPE, MIME_APPLICATION_JSON);
    upsert_req_header(
        req.get_mut_headers(),
        CONTENT_TYPE,
        MIME_APPLICATION_MSGPACK,
    );
    assert!(find_req_header_vals(req.get_headers(), CONTENT_TYPE).is_some());
    assert!(find_req_header_vals(req.get_headers(), "x-missing").is_none());
    req.get_mut_headers().get_mut(CONTENT_TYPE).unwrap().clear();
    upsert_req_header(req.get_mut_headers(), CONTENT_TYPE, MIME_APPLICATION_JSON);
    inflate_req_headers(&mut req);
    assert!(find_req_header_vals(req.get_headers(), CONTENT_TYPE).is_some());
    upsert_req_header(
        req.get_mut_headers(),
        CONTENT_TYPE,
        MIME_APPLICATION_MSGPACK,
    );

    let mut resp: Response = Response::default();
    assert!(find_resp_header_back(resp.get_headers(), CONTENT_TYPE).is_none());
    upsert_resp_header(resp.get_mut_headers(), CONTENT_TYPE, MIME_APPLICATION_JSON);
    upsert_resp_header(resp.get_mut_headers(), CONTENT_TYPE, MIME_APPLICATION_JSON);
    upsert_resp_header(
        resp.get_mut_headers(),
        CONTENT_TYPE,
        MIME_APPLICATION_MSGPACK,
    );
    assert_eq!(
        find_resp_header_back(resp.get_headers(), CONTENT_TYPE),
        Some(MIME_APPLICATION_MSGPACK)
    );
    assert!(find_resp_header_back(resp.get_headers(), "x-missing").is_none());
    resp.get_mut_headers()
        .get_mut(CONTENT_TYPE)
        .unwrap()
        .clear();
    upsert_resp_header(resp.get_mut_headers(), CONTENT_TYPE, MIME_APPLICATION_JSON);
    merge_vary_accept(&mut resp);
    assert_eq!(
        find_resp_header_back(resp.get_headers(), HEADER_VARY_LOWER),
        Some("Accept")
    );
    merge_vary_accept(&mut resp);
    set_resp_hdr(&mut resp, HEADER_VARY_LOWER, "Accept-Encoding");
    merge_vary_accept(&mut resp);
    assert_eq!(
        find_resp_header_back(resp.get_headers(), HEADER_VARY_LOWER),
        Some("Accept-Encoding, Accept")
    );
    set_resp_hdr(&mut resp, HEADER_VARY_LOWER, "*");
    merge_vary_accept(&mut resp);
    assert_eq!(
        find_resp_header_back(resp.get_headers(), HEADER_VARY_LOWER),
        Some("*")
    );
    set_resp_hdr(&mut resp, HEADER_VARY_LOWER, "   ");
    merge_vary_accept(&mut resp);
    assert_eq!(
        find_resp_header_back(resp.get_headers(), HEADER_VARY_LOWER),
        Some("Accept")
    );
    resp.get_mut_headers()
        .get_mut(HEADER_VARY_LOWER)
        .unwrap()
        .clear();
    merge_vary_accept(&mut resp);
    assert_eq!(
        find_resp_header_back(resp.get_headers(), HEADER_VARY_LOWER),
        Some("Accept")
    );
    inflate_resp_headers(&mut resp);
    assert_eq!(
        find_resp_header_back(resp.get_headers(), CONTENT_TYPE),
        Some(MIME_APPLICATION_JSON)
    );
    upsert_resp_header(
        resp.get_mut_headers(),
        CONTENT_TYPE,
        MIME_APPLICATION_MSGPACK,
    );
    merge_vary_accept(&mut resp);

    let mut stack_buf: [MaybeUninit<u8>; INT_STACK_BUF_LEN] =
        [const { MaybeUninit::uninit() }; INT_STACK_BUF_LEN];
    assert_eq!(format_usize_stack(0, &mut stack_buf), "0");
    assert_eq!(format_usize_stack(42, &mut stack_buf), "42");
    assert_eq!(format_usize_stack(12345, &mut stack_buf), "12345");
    let mut num_out: Vec<u8> = Vec::new();
    format_u64_into(7, &mut num_out);
    num_out.push(b',');
    format_u64_into(89, &mut num_out);
    num_out.push(b',');
    format_u64_into(123456, &mut num_out);
    num_out.push(b',');
    format_i64_into(-42, &mut num_out);
    assert_eq!(num_out, b"7,89,123456,-42");
}

#[test]
fn test_full_msgpack_spec_validation_and_bidirectional_transcoding() {
    let engine: MsgPackCodecEngine = MsgPackCodecEngine::compile(
        MsgPackCodecConfig::default().with_ext_policy(MsgPackExtPolicy::AllowAll),
    )
    .unwrap();

    let mut payload: Vec<u8> = Vec::new();
    payload.push(0xde);
    payload.extend_from_slice(&26u16.to_be_bytes());
    fn push_key(buf: &mut Vec<u8>, k: &str) {
        buf.push(0xa0 | (k.len() as u8));
        buf.extend_from_slice(k.as_bytes());
    }
    push_key(&mut payload, "pfix");
    payload.push(0x2a);
    push_key(&mut payload, "nfix");
    payload.push(0xfb);
    push_key(&mut payload, "nil");
    payload.push(0xc0);
    push_key(&mut payload, "f");
    payload.push(0xc2);
    push_key(&mut payload, "t");
    payload.push(0xc3);
    push_key(&mut payload, "u8");
    payload.extend_from_slice(&[0xcc, 200]);
    push_key(&mut payload, "u16");
    payload.push(0xcd);
    payload.extend_from_slice(&500u16.to_be_bytes());
    push_key(&mut payload, "u32");
    payload.push(0xce);
    payload.extend_from_slice(&70_000u32.to_be_bytes());
    push_key(&mut payload, "u64");
    payload.push(0xcf);
    payload.extend_from_slice(&5_000_000_000u64.to_be_bytes());
    push_key(&mut payload, "i8");
    payload.extend_from_slice(&[0xd0, (-100i8) as u8]);
    push_key(&mut payload, "i16");
    payload.push(0xd1);
    payload.extend_from_slice(&(-1000i16).to_be_bytes());
    push_key(&mut payload, "i32");
    payload.push(0xd2);
    payload.extend_from_slice(&(-100_000i32).to_be_bytes());
    push_key(&mut payload, "i64");
    payload.push(0xd3);
    payload.extend_from_slice(&(-5_000_000_000i64).to_be_bytes());
    push_key(&mut payload, "f32");
    payload.push(0xca);
    payload.extend_from_slice(&1.5f32.to_bits().to_be_bytes());
    push_key(&mut payload, "f64");
    payload.push(0xcb);
    payload.extend_from_slice(&2.25f64.to_bits().to_be_bytes());
    push_key(&mut payload, "str8");
    let esc_str: &str = "\"\\\x08\x0c\n\r\t\x01ok";
    payload.extend_from_slice(&[0xd9, esc_str.len() as u8]);
    payload.extend_from_slice(esc_str.as_bytes());
    push_key(&mut payload, "str16");
    payload.push(0xda);
    payload.extend_from_slice(&3u16.to_be_bytes());
    payload.extend_from_slice(b"abc");
    push_key(&mut payload, "str32");
    payload.push(0xdb);
    payload.extend_from_slice(&2u32.to_be_bytes());
    payload.extend_from_slice(b"xy");
    push_key(&mut payload, "bin");
    payload.extend_from_slice(&[
        0x93, 0xc4, 1, b'A', 0xc5, 0, 2, b'B', b'C', 0xc6, 0, 0, 0, 3, b'D', b'E', b'F',
    ]);
    push_key(&mut payload, "exts");
    payload.push(0xdc);
    payload.extend_from_slice(&8u16.to_be_bytes());
    payload.extend_from_slice(&[0xd4, 1, 0xaa]);
    payload.extend_from_slice(&[0xd5, 2, 1, 2]);
    payload.extend_from_slice(&[0xd6, 3, 1, 2, 3, 4]);
    payload.extend_from_slice(&[0xd7, 4, 1, 2, 3, 4, 5, 6, 7, 8]);
    payload.push(0xd8);
    payload.push(5);
    payload.extend_from_slice(&[0u8; 16]);
    payload.extend_from_slice(&[0xc7, 1, 6, 0xff]);
    payload.extend_from_slice(&[0xc8, 0, 2, 7, 0x01, 0x02]);
    payload.extend_from_slice(&[0xc9, 0, 0, 0, 1, 8, 0x03]);
    push_key(&mut payload, "earr");
    payload.push(0x90);
    push_key(&mut payload, "emap");
    payload.push(0x80);
    push_key(&mut payload, "arr32");
    payload.push(0xdd);
    payload.extend_from_slice(&1u32.to_be_bytes());
    payload.push(0x01);
    push_key(&mut payload, "map32");
    payload.push(0xdf);
    payload.extend_from_slice(&1u32.to_be_bytes());
    push_key(&mut payload, "k");
    payload.push(0x02);
    push_key(&mut payload, "fmap");
    payload.extend_from_slice(&[0x81, 0xa1, b'a', 0x03]);
    push_key(&mut payload, "nested");
    payload.extend_from_slice(&[0x92, 0x01, 0x02]);

    let stats: MsgPackStats = engine.validate(&payload).unwrap();
    assert_eq!(stats.get_byte_len(), payload.len());
    assert_eq!(stats.get_ext_count(), 8);
    assert!(stats.get_max_depth() >= 2);
    assert!(stats.get_element_count() > 20);

    let json_bytes: Vec<u8> = engine.msgpack_to_json(&payload).unwrap();
    let json_str: &str = from_utf8(&json_bytes).unwrap();
    assert!(json_str.contains("\"pfix\":42"));
    assert!(json_str.contains("\"nfix\":-5"));
    assert!(json_str.contains("\"nil\":null"));
    assert!(json_str.contains("\"$bin\":\"QQ==\""));
    assert!(json_str.contains("\"$ext\":1"));

    let rt_mp: Vec<u8> = engine.json_to_msgpack(&json_bytes).unwrap();
    let rt_stats: MsgPackStats = engine.validate(&rt_mp).unwrap();
    assert!(rt_stats.get_element_count() > 20);

    let rich_json: &[u8] = br#" {
        "nil": null,
        "t": true,
        "f": false,
        "z": 0,
        "u8": 200,
        "u16": 500,
        "u32": 70000,
        "u64": 5000000000,
        "nfix": -5,
        "i8": -100,
        "i16": -1000,
        "i32": -100000,
        "i64": -5000000000,
        "big": 99999999999999999999999,
        "nbig": -99999999999999999999999,
        "fl": 3.5e+1,
        "fl2": 1.25e-1,
        "esc": "\"\\\/\b\f\n\r\t\u0041\uD83D\uDE00",
        "s8": "012345678901234567890123456789012345",
        "ea": [],
        "eo": {},
        "arr": [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]
    } "#;
    let mp_rich: Vec<u8> = engine.json_to_msgpack(rich_json).unwrap();
    let back_json: Vec<u8> = engine.msgpack_to_json(&mp_rich).unwrap();
    let back_str: &str = from_utf8(&back_json).unwrap();
    assert!(back_str.contains("A\u{1F600}"));
    assert!(back_str.contains("\"u64\":5000000000"));
    assert!(back_str.contains("\"i64\":-5000000000"));

    let mut big_str_json: Vec<u8> = Vec::new();
    big_str_json.push(b'"');
    big_str_json.extend(repeat_n(b'a', 300));
    big_str_json.push(b'"');
    let mp_s16: Vec<u8> = engine.json_to_msgpack(&big_str_json).unwrap();
    assert_eq!(mp_s16[0], 0xda);
    let mut dummy_out: Vec<u8> = Vec::new();
    write_msgpack_str(&vec![b'x'; 70_000], &mut dummy_out);
    assert_eq!(dummy_out[0], 0xdb);
    dummy_out.clear();
    write_msgpack_container_header(false, 70_000, &mut dummy_out);
    assert_eq!(dummy_out[0], 0xdd);
    dummy_out.clear();
    write_msgpack_container_header(true, 20, &mut dummy_out);
    assert_eq!(dummy_out[0], 0xde);
    dummy_out.clear();
    write_msgpack_container_header(true, 70_000, &mut dummy_out);
    assert_eq!(dummy_out[0], 0xdf);
}

#[test]
fn test_validation_and_transcoding_errors_and_display() {
    let engine: MsgPackCodecEngine = MsgPackCodecEngine::compile(
        MsgPackCodecConfig::default()
            .with_max_payload_bytes(64)
            .with_max_nesting_depth(2)
            .with_max_container_elements(5)
            .with_ext_policy(MsgPackExtPolicy::AllowList(vec![1])),
    )
    .unwrap();

    assert_eq!(
        engine.validate(&[]),
        Err(MsgPackValidationError::EmptyPayload)
    );
    assert_eq!(
        engine.validate(&[0u8; 65]),
        Err(MsgPackValidationError::PayloadTooLarge)
    );
    assert_eq!(
        engine.validate(&[0xc1]),
        Err(MsgPackValidationError::ReservedFormatByte)
    );
    assert_eq!(
        engine.validate(&[0xcc]),
        Err(MsgPackValidationError::UnexpectedEof)
    );
    assert_eq!(
        engine.validate(&[0xcd, 0x01]),
        Err(MsgPackValidationError::UnexpectedEof)
    );
    assert_eq!(
        engine.validate(&[0xce, 0x01, 0x02]),
        Err(MsgPackValidationError::UnexpectedEof)
    );
    assert_eq!(
        engine.validate(&[0xcf, 0x01, 0x02]),
        Err(MsgPackValidationError::UnexpectedEof)
    );
    assert_eq!(
        engine.validate(&[0xa2, 0xff, 0xfe]),
        Err(MsgPackValidationError::InvalidUtf8)
    );
    assert_eq!(
        engine.validate(&[0x91, 0x91, 0x91, 0x01]),
        Err(MsgPackValidationError::MaxDepthExceeded)
    );
    assert_eq!(
        engine.validate(&[0x81, 0xa1, b'a', 0x81, 0xa1, b'b', 0x81, 0xa1, b'c', 0x01]),
        Err(MsgPackValidationError::MaxDepthExceeded)
    );
    assert_eq!(
        engine.validate(&[0x96, 1, 2, 3, 4, 5, 6]),
        Err(MsgPackValidationError::MaxElementsExceeded)
    );
    assert_eq!(
        engine.validate(&[0x86, 0xa1, b'a', 1]),
        Err(MsgPackValidationError::MaxElementsExceeded)
    );
    assert_eq!(
        engine.validate(&[0x92, 0x92, 1, 2, 0x92, 3, 4]),
        Err(MsgPackValidationError::MaxElementsExceeded)
    );
    assert_eq!(
        engine.validate(&[0x01, 0x02]),
        Err(MsgPackValidationError::TrailingBytes)
    );
    assert_eq!(
        engine.validate(&[0xd4, 2, 0xaa]),
        Err(MsgPackValidationError::ExtTypeDisallowed(2))
    );
    assert!(engine.validate(&[0xd4, 1, 0xaa]).is_ok());

    let reject_ext: MsgPackCodecEngine = MsgPackCodecEngine::compile(
        MsgPackCodecConfig::default().with_ext_policy(MsgPackExtPolicy::RejectAll),
    )
    .unwrap();
    assert_eq!(
        reject_ext.validate(&[0xd4, 1, 0xaa]),
        Err(MsgPackValidationError::ExtTypeDisallowed(1))
    );

    assert_eq!(
        engine.msgpack_to_json(&[0x81, 0x01, 0x02]),
        Err(MsgPackValidationError::NonStringMapKey)
    );
    let mut nan_f32: Vec<u8> = vec![0xca];
    nan_f32.extend_from_slice(&f32::NAN.to_bits().to_be_bytes());
    assert_eq!(
        engine.msgpack_to_json(&nan_f32),
        Err(MsgPackValidationError::NonFiniteFloat)
    );
    let mut inf_f64: Vec<u8> = vec![0xcb];
    inf_f64.extend_from_slice(&f64::INFINITY.to_bits().to_be_bytes());
    assert_eq!(
        engine.msgpack_to_json(&inf_f64),
        Err(MsgPackValidationError::NonFiniteFloat)
    );

    assert_eq!(
        engine.json_to_msgpack(&[]),
        Err(MsgPackValidationError::EmptyPayload)
    );
    assert_eq!(
        engine.json_to_msgpack(&[b'1'; 65]),
        Err(MsgPackValidationError::PayloadTooLarge)
    );
    assert_eq!(
        engine.json_to_msgpack(&[0xff]),
        Err(MsgPackValidationError::InvalidUtf8)
    );
    assert_eq!(
        engine.json_to_msgpack(b"nulx"),
        Err(MsgPackValidationError::InvalidJson)
    );
    assert_eq!(
        engine.json_to_msgpack(b"trux"),
        Err(MsgPackValidationError::InvalidJson)
    );
    assert_eq!(
        engine.json_to_msgpack(b"falsx"),
        Err(MsgPackValidationError::InvalidJson)
    );
    assert_eq!(
        engine.json_to_msgpack(b"\"unclosed"),
        Err(MsgPackValidationError::InvalidJson)
    );
    assert_eq!(
        engine.json_to_msgpack(b"\"a\x01b\""),
        Err(MsgPackValidationError::InvalidJson)
    );
    assert_eq!(
        engine.json_to_msgpack(b"\"\\n\x01\""),
        Err(MsgPackValidationError::InvalidJson)
    );
    assert_eq!(
        engine.json_to_msgpack(b"\"\\x\""),
        Err(MsgPackValidationError::InvalidJson)
    );
    assert_eq!(
        engine.json_to_msgpack(b"\"\\"),
        Err(MsgPackValidationError::InvalidJson)
    );
    assert_eq!(
        engine.json_to_msgpack(b"\"\\n"),
        Err(MsgPackValidationError::InvalidJson)
    );
    assert_eq!(
        engine.json_to_msgpack(b"\"\\u12\""),
        Err(MsgPackValidationError::InvalidJson)
    );
    assert_eq!(
        engine.json_to_msgpack(b"\"\\u123g\""),
        Err(MsgPackValidationError::InvalidJson)
    );
    assert_eq!(
        engine.json_to_msgpack(b"\"\\uD83D\""),
        Err(MsgPackValidationError::InvalidJson)
    );
    assert_eq!(
        engine.json_to_msgpack(b"\"\\uD83D\\u0041\""),
        Err(MsgPackValidationError::InvalidJson)
    );
    assert_eq!(
        engine.json_to_msgpack(b"\"\\uDC00\""),
        Err(MsgPackValidationError::InvalidJson)
    );
    assert_eq!(
        engine.json_to_msgpack(b"-"),
        Err(MsgPackValidationError::InvalidJson)
    );
    assert_eq!(
        engine.json_to_msgpack(b"01"),
        Err(MsgPackValidationError::InvalidJson)
    );
    assert_eq!(
        engine.json_to_msgpack(b"1."),
        Err(MsgPackValidationError::InvalidJson)
    );
    assert_eq!(
        engine.json_to_msgpack(b"1e"),
        Err(MsgPackValidationError::InvalidJson)
    );
    assert_eq!(
        engine.json_to_msgpack(b"1e999"),
        Err(MsgPackValidationError::NonFiniteFloat)
    );
    assert_eq!(
        engine.json_to_msgpack(b"[[[1]]]"),
        Err(MsgPackValidationError::MaxDepthExceeded)
    );
    assert_eq!(
        engine.json_to_msgpack(b"{\"a\":{\"b\":{\"c\":1}}}"),
        Err(MsgPackValidationError::MaxDepthExceeded)
    );
    assert_eq!(
        engine.json_to_msgpack(b"[1,2,3,4,5]"),
        Err(MsgPackValidationError::MaxElementsExceeded)
    );
    assert_eq!(
        engine.json_to_msgpack(b"[1 2]"),
        Err(MsgPackValidationError::InvalidJson)
    );
    assert_eq!(
        engine.json_to_msgpack(b"{1:2}"),
        Err(MsgPackValidationError::InvalidJson)
    );
    assert_eq!(
        engine.json_to_msgpack(b"{\"a\" 1}"),
        Err(MsgPackValidationError::InvalidJson)
    );
    assert_eq!(
        engine.json_to_msgpack(b"{\"a\":1 \"b\":2}"),
        Err(MsgPackValidationError::InvalidJson)
    );
    assert_eq!(
        engine.json_to_msgpack(b"1 2"),
        Err(MsgPackValidationError::InvalidJson)
    );
    assert_eq!(
        engine.json_to_msgpack(b"@"),
        Err(MsgPackValidationError::InvalidJson)
    );

    let val_errs: [MsgPackValidationError; 12] = [
        MsgPackValidationError::EmptyPayload,
        MsgPackValidationError::PayloadTooLarge,
        MsgPackValidationError::UnexpectedEof,
        MsgPackValidationError::ReservedFormatByte,
        MsgPackValidationError::InvalidUtf8,
        MsgPackValidationError::MaxDepthExceeded,
        MsgPackValidationError::MaxElementsExceeded,
        MsgPackValidationError::TrailingBytes,
        MsgPackValidationError::ExtTypeDisallowed(-1),
        MsgPackValidationError::NonStringMapKey,
        MsgPackValidationError::NonFiniteFloat,
        MsgPackValidationError::InvalidJson,
    ];
    for e in val_errs {
        assert!(!e.to_string().is_empty());
    }

    assert!(
        MsgPackCodecEngine::compile(MsgPackCodecConfig::default().with_max_payload_bytes(0))
            .is_err()
    );
    assert!(
        MsgPackCodecEngine::compile(MsgPackCodecConfig::default().with_max_nesting_depth(0))
            .is_err()
    );
    assert!(
        MsgPackCodecEngine::compile(MsgPackCodecConfig::default().with_max_nesting_depth(129))
            .is_err()
    );
    assert!(
        MsgPackCodecEngine::compile(MsgPackCodecConfig::default().with_max_container_elements(0))
            .is_err()
    );
    assert!(
        MsgPackCodecEngine::compile(
            MsgPackCodecConfig::default().with_response_content_type("bad\r\n")
        )
        .is_err()
    );
    assert!(
        MsgPackCodecEngine::compile(
            MsgPackCodecConfig::default().with_reject_content_type("bad\r\n")
        )
        .is_err()
    );
    assert!(
        MsgPackCodecEngine::compile(
            MsgPackCodecConfig::default().with_route_rule(MsgPackRouteRule::for_prefix("bad"))
        )
        .is_err()
    );
    assert!(
        MsgPackCodecEngine::compile(
            MsgPackCodecConfig::default()
                .with_route_rule(MsgPackRouteRule::for_prefix("/a").with_max_payload_bytes(0))
        )
        .is_err()
    );
    assert!(
        MsgPackCodecEngine::compile(
            MsgPackCodecConfig::default()
                .with_route_rule(MsgPackRouteRule::for_prefix("/a").with_max_nesting_depth(0))
        )
        .is_err()
    );
    assert!(
        MsgPackCodecEngine::compile(
            MsgPackCodecConfig::default()
                .with_route_rule(MsgPackRouteRule::for_prefix("/a").with_max_nesting_depth(200))
        )
        .is_err()
    );

    let cfg_errs: [MsgPackCodecError; 6] = [
        MsgPackCodecError::InvalidMaxPayload,
        MsgPackCodecError::InvalidMaxDepth,
        MsgPackCodecError::InvalidMaxElements,
        MsgPackCodecError::InvalidPathRule("bad".to_owned()),
        MsgPackCodecError::InvalidHeaderValue("bad".to_owned()),
        MsgPackCodecError::AlreadyInitialized,
    ];
    for e in cfg_errs {
        assert!(!e.to_string().is_empty());
    }
}

#[tokio::test]
async fn test_presets_middleware_transcoding_wire_frames_and_singleton() {
    for preset in [
        MsgPackCodecPreset::StrictRpc,
        MsgPackCodecPreset::ApiBridge,
        MsgPackCodecPreset::LowLatencyTelemetry,
        MsgPackCodecPreset::PassthroughValidate,
        MsgPackCodecPreset::MonitorAudit,
    ] {
        let cfg: MsgPackCodecConfig = MsgPackCodecConfig::from_preset(preset);
        assert!(MsgPackCodecEngine::compile(cfg).is_ok());
    }

    let disabled: MsgPackCodecEngine =
        MsgPackCodecEngine::compile(MsgPackCodecConfig::default().with_enabled(false)).unwrap();
    let mut ctx_dis: Context = Context::default();
    assert_eq!(
        disabled.evaluate_request_sync(&mut ctx_dis),
        Some(Status::Continue)
    );
    assert_eq!(disabled.apply_response(&mut ctx_dis), Status::Continue);
    assert_eq!(
        MsgPackCodecPlugin::summary(&ctx_dis)
            .unwrap()
            .get_decision(),
        MsgPackCodecDecision::Bypassed
    );

    let bridge: MsgPackCodecEngine = MsgPackCodecEngine::compile(
        MsgPackCodecConfig::api_bridge()
            .with_route_rule(
                MsgPackRouteRule::for_prefix("/").with_mode(MsgPackCodecMode::BridgeTranscode),
            )
            .with_route_rule(
                MsgPackRouteRule::for_prefix("/strict")
                    .with_mode(MsgPackCodecMode::RequireMsgPack)
                    .with_max_payload_bytes(32)
                    .with_max_nesting_depth(4)
                    .with_ext_policy(MsgPackExtPolicy::RejectAll),
            )
            .with_route_rule(MsgPackRouteRule::exempt_prefix("/skip")),
    )
    .unwrap();

    let mut ctx_skip: Context = Context::default();
    ctx_skip
        .get_mut_request()
        .set_path("/skip/health".to_owned());
    assert_eq!(
        bridge.evaluate_request_sync(&mut ctx_skip),
        Some(Status::Continue)
    );
    assert_eq!(bridge.apply_response(&mut ctx_skip), Status::Continue);
    assert_eq!(
        find_resp_header_back(ctx_skip.get_response().get_headers(), HEADER_MSGPACK_CODEC),
        Some(CODEC_STATUS_BYPASS)
    );

    let mp_body: Vec<u8> = bridge.json_to_msgpack(br#"{"ok":true,"n":7}"#).unwrap();
    let mut ctx_both: Context = Context::default();
    ctx_both
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/api/items".to_owned())
        .set_body(mp_body);
    set_req_hdr(
        ctx_both.get_mut_request(),
        CONTENT_TYPE,
        MIME_APPLICATION_MSGPACK,
    );
    set_req_hdr(
        ctx_both.get_mut_request(),
        HEADER_ACCEPT_LOWER,
        MIME_APPLICATION_MSGPACK,
    );
    assert_eq!(
        bridge.evaluate_request_sync(&mut ctx_both),
        Some(Status::Continue)
    );
    assert_eq!(
        ctx_both.get_request().get_body().as_slice(),
        br#"{"ok":true,"n":7}"#
    );
    assert_eq!(
        MsgPackCodecPlugin::summary(&ctx_both)
            .unwrap()
            .get_decision(),
        MsgPackCodecDecision::TranscodedRequest
    );
    ctx_both
        .get_mut_response()
        .set_status_code(200)
        .set_header(CONTENT_TYPE, MIME_APPLICATION_JSON)
        .set_body(br#"{"saved":true}"#);
    assert_eq!(bridge.apply_response(&mut ctx_both), Status::Continue);
    assert_eq!(
        MsgPackCodecPlugin::summary(&ctx_both)
            .unwrap()
            .get_decision(),
        MsgPackCodecDecision::TranscodedBoth
    );
    assert_eq!(
        find_resp_header_back(ctx_both.get_response().get_headers(), CONTENT_TYPE),
        Some(MIME_APPLICATION_MSGPACK)
    );
    assert_eq!(
        find_resp_header_back(ctx_both.get_response().get_headers(), HEADER_MSGPACK_CODEC),
        Some(CODEC_STATUS_TRANSCODED_BOTH)
    );

    let mut ctx_resp_only: Context = Context::default();
    ctx_resp_only
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/api/items".to_owned());
    set_req_hdr(
        ctx_resp_only.get_mut_request(),
        HEADER_ACCEPT_LOWER,
        MIME_APPLICATION_MSGPACK,
    );
    ctx_resp_only
        .get_mut_response()
        .set_status_code(200)
        .set_header(CONTENT_TYPE, MIME_APPLICATION_JSON)
        .set_body(br#"{"v":1}"#);
    assert_eq!(bridge.apply_response(&mut ctx_resp_only), Status::Continue);
    assert_eq!(
        find_resp_header_back(
            ctx_resp_only.get_response().get_headers(),
            HEADER_MSGPACK_CODEC
        ),
        Some(CODEC_STATUS_TRANSCODED_RESP)
    );

    let mut ctx_keepalive: Context = Context::default();
    ctx_keepalive
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/api/items".to_owned());
    assert_eq!(
        bridge.evaluate_request_sync(&mut ctx_keepalive),
        Some(Status::Continue)
    );
    assert_eq!(
        bridge.evaluate_request_sync(&mut ctx_keepalive),
        Some(Status::Continue)
    );
    let shared_clone: ArcAnySendSync = ctx_keepalive
        .get_attributes()
        .get(ATTR_MAP_KEY_SUMMARY)
        .unwrap()
        .clone();
    assert_eq!(
        bridge.evaluate_request_sync(&mut ctx_keepalive),
        Some(Status::Continue)
    );
    drop(shared_clone);
    inflate_attrs(&mut ctx_keepalive);
    assert_eq!(
        bridge.evaluate_request_sync(&mut ctx_keepalive),
        Some(Status::Continue)
    );
    assert!(MsgPackCodecPlugin::summary(&ctx_keepalive).is_some());

    let strict: MsgPackCodecEngine = MsgPackCodecEngine::compile(
        MsgPackCodecConfig::strict_rpc()
            .with_max_payload_bytes(16)
            .with_route_rule(MsgPackRouteRule::for_prefix("/a")),
    )
    .unwrap();
    assert_eq!(
        strict.resolve_policy("/z/item").0,
        MsgPackCodecMode::RequireMsgPack
    );

    let reject_cases: [RejectCase<'_>; 8] = [
        (
            Method::Post,
            HttpVersion::Http1_1,
            Some(MIME_APPLICATION_MSGPACK),
            None,
            vec![0xc1],
            400,
        ),
        (
            Method::Head,
            HttpVersion::Http1_1,
            Some(MIME_APPLICATION_MSGPACK),
            None,
            vec![0xc1],
            400,
        ),
        (
            Method::Get,
            HttpVersion::Http1_1,
            None,
            Some("text/html"),
            vec![],
            406,
        ),
        (
            Method::Head,
            HttpVersion::Http1_1,
            None,
            Some("text/html"),
            vec![],
            406,
        ),
        (
            Method::Post,
            HttpVersion::Http1_1,
            Some(MIME_APPLICATION_MSGPACK),
            None,
            vec![0u8; 32],
            413,
        ),
        (
            Method::Head,
            HttpVersion::Http1_1,
            Some(MIME_APPLICATION_MSGPACK),
            None,
            vec![0u8; 32],
            413,
        ),
        (
            Method::Post,
            HttpVersion::Http1_1,
            Some(MIME_APPLICATION_JSON),
            None,
            b"{}".to_vec(),
            415,
        ),
        (
            Method::Head,
            HttpVersion::Http1_1,
            Some(MIME_APPLICATION_JSON),
            None,
            b"{}".to_vec(),
            415,
        ),
    ];
    for (method, version, ct, acc, body, expected_status) in reject_cases {
        let (mut stream, mut client): (Stream, TcpStream) = make_test_stream().await;
        let mut ctx: Context = Context::default();
        ctx.get_mut_request()
            .set_method(method.clone())
            .set_version(version)
            .set_path("/rpc/call".to_owned())
            .set_body(body);
        if let Some(c) = ct {
            set_req_hdr(ctx.get_mut_request(), CONTENT_TYPE, c);
        }
        if let Some(a) = acc {
            set_req_hdr(ctx.get_mut_request(), HEADER_ACCEPT_LOWER, a);
        }
        assert_eq!(strict.evaluate_request_sync(&mut ctx), None);
        assert_eq!(
            strict.handle_request(&mut stream, &mut ctx).await,
            Status::Reject
        );
        drop(stream);
        let mut wire: Vec<u8> = Vec::new();
        let _: usize = client.read_to_end(&mut wire).await.unwrap();
        let text: String = String::from_utf8_lossy(&wire).into_owned();
        assert!(text.starts_with(&format!("HTTP/1.1 {expected_status}")));
    }

    for is_head in [false, true] {
        let (mut stream, _client): (Stream, TcpStream) = make_test_stream().await;
        let mut ctx: Context = Context::default();
        ctx.get_mut_request()
            .set_method(if is_head { Method::Head } else { Method::Post })
            .set_version(HttpVersion::Http2)
            .set_path("/rpc/call".to_owned())
            .set_body(vec![0xc1]);
        set_req_hdr(
            ctx.get_mut_request(),
            CONTENT_TYPE,
            MIME_APPLICATION_MSGPACK,
        );
        assert_eq!(
            strict.handle_request(&mut stream, &mut ctx).await,
            Status::Reject
        );
        assert_eq!(
            ctx.get_response().get_status_code(),
            HttpStatus::BadRequest.code()
        );
    }

    let mut ctx_slot: Context = Context::default();
    assert_eq!(take_pending_reject(&mut ctx_slot), None);
    put_pending_reject(&mut ctx_slot, RejectKind::BadRequest);
    put_pending_reject(&mut ctx_slot, RejectKind::PayloadTooLarge);
    assert_eq!(
        take_pending_reject(&mut ctx_slot),
        Some(RejectKind::PayloadTooLarge)
    );
    let shared_rej: ArcAnySendSync = ctx_slot
        .get_attributes()
        .get(ATTR_MAP_KEY_PENDING_REJECT)
        .unwrap()
        .clone();
    put_pending_reject(&mut ctx_slot, RejectKind::NotAcceptable);
    drop(shared_rej);
    let shared_rej2: ArcAnySendSync = ctx_slot
        .get_attributes()
        .get(ATTR_MAP_KEY_PENDING_REJECT)
        .unwrap()
        .clone();
    assert_eq!(
        take_pending_reject(&mut ctx_slot),
        Some(RejectKind::NotAcceptable)
    );
    drop(shared_rej2);
    inflate_attrs(&mut ctx_slot);
    put_pending_reject(&mut ctx_slot, RejectKind::UnsupportedMediaType);
    assert_eq!(
        take_pending_reject(&mut ctx_slot),
        Some(RejectKind::UnsupportedMediaType)
    );

    let monitor: MsgPackCodecEngine =
        MsgPackCodecEngine::compile(MsgPackCodecConfig::monitor_audit()).unwrap();
    let mut ctx_mon: Context = Context::default();
    ctx_mon
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/rpc/call".to_owned())
        .set_body(vec![0xc1]);
    set_req_hdr(
        ctx_mon.get_mut_request(),
        CONTENT_TYPE,
        MIME_APPLICATION_MSGPACK,
    );
    assert_eq!(
        monitor.evaluate_request_sync(&mut ctx_mon),
        Some(Status::Continue)
    );
    assert_eq!(monitor.apply_response(&mut ctx_mon), Status::Continue);
    assert_eq!(
        find_resp_header_back(ctx_mon.get_response().get_headers(), HEADER_MSGPACK_CODEC),
        Some(CODEC_STATUS_MONITOR_VIOLATION)
    );
    assert_eq!(monitor.metrics().get_monitor_violations_total(), 1);
    monitor.reset_metrics();
    assert_eq!(monitor.metrics().get_monitor_violations_total(), 0);

    let passthrough: MsgPackCodecEngine =
        MsgPackCodecEngine::compile(MsgPackCodecConfig::passthrough_validate()).unwrap();
    let mut ctx_val: Context = Context::default();
    ctx_val
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/v".to_owned())
        .set_body(vec![0x01]);
    set_req_hdr(
        ctx_val.get_mut_request(),
        CONTENT_TYPE,
        MIME_APPLICATION_MSGPACK,
    );
    assert_eq!(
        passthrough.evaluate_request_sync(&mut ctx_val),
        Some(Status::Continue)
    );
    assert_eq!(passthrough.apply_response(&mut ctx_val), Status::Continue);
    assert_eq!(
        find_resp_header_back(ctx_val.get_response().get_headers(), HEADER_MSGPACK_CODEC),
        Some(CODEC_STATUS_VALIDATED)
    );
    assert_eq!(
        codec_status_label(MsgPackCodecDecision::Passthrough),
        CODEC_STATUS_PASSTHROUGH
    );
    assert_eq!(
        codec_status_label(MsgPackCodecDecision::RejectedBadRequest),
        CODEC_STATUS_REJECTED
    );

    let (mut s0, _c0): (Stream, TcpStream) = make_test_stream().await;
    let mut ctx_uninit: Context = Context::default();
    assert!(!MsgPackCodecPlugin::is_initialized());
    assert!(MsgPackCodecPlugin::engine().is_none());
    assert!(MsgPackCodecPlugin::metrics().is_none());
    assert_eq!(
        MsgPackCodecRequestHook::try_handle_sync(&mut s0, &mut ctx_uninit),
        Some(Status::Continue)
    );
    assert_eq!(
        MsgPackCodecResponseHook::try_handle_sync(&mut s0, &mut ctx_uninit),
        Some(Status::Continue)
    );
    assert_eq!(
        MsgPackCodecRequestHook::new(&mut s0, &mut ctx_uninit)
            .await
            .handle(&mut s0, &mut ctx_uninit)
            .await,
        Status::Continue
    );
    assert_eq!(
        MsgPackCodecResponseHook::new(&mut s0, &mut ctx_uninit)
            .await
            .handle(&mut s0, &mut ctx_uninit)
            .await,
        Status::Continue
    );

    let local_slot: OnceLock<MsgPackCodecEngine> = OnceLock::new();
    assert!(MsgPackCodecPlugin::init_in(&local_slot, MsgPackCodecConfig::api_bridge()).is_ok());
    assert_eq!(
        MsgPackCodecPlugin::init_in(&local_slot, MsgPackCodecConfig::api_bridge()).err(),
        Some(MsgPackCodecError::AlreadyInitialized)
    );

    assert!(MsgPackCodecPlugin::init(MsgPackCodecConfig::api_bridge()).is_ok());
    assert!(MsgPackCodecPlugin::is_initialized());
    assert!(MsgPackCodecPlugin::engine().is_some());
    assert!(MsgPackCodecPlugin::metrics().is_some());
    let mut ctx_g: Context = Context::default();
    ctx_g
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/api/test".to_owned());
    assert_eq!(
        MsgPackCodecRequestHook::try_handle_sync(&mut s0, &mut ctx_g),
        Some(Status::Continue)
    );
    assert_eq!(
        MsgPackCodecResponseHook::try_handle_sync(&mut s0, &mut ctx_g),
        Some(Status::Continue)
    );
    assert_eq!(
        MsgPackCodecRequestHook::new(&mut s0, &mut ctx_g)
            .await
            .handle(&mut s0, &mut ctx_g)
            .await,
        Status::Continue
    );
    assert_eq!(
        MsgPackCodecResponseHook::new(&mut s0, &mut ctx_g)
            .await
            .handle(&mut s0, &mut ctx_g)
            .await,
        Status::Continue
    );

    assert_eq!(classify_content_type("application/xxxx"), MediaKind::Other);
    assert_eq!(
        classify_content_type("application/xxxxxxx"),
        MediaKind::Other
    );
    assert_eq!(
        classify_content_type("application/xxxxxxxxx"),
        MediaKind::Other
    );
    assert_eq!(
        classify_content_type("application/xxxxxxxxxxx"),
        MediaKind::Other
    );
    assert_eq!(
        negotiate_accept_values(&VecDeque::from([
            "a/b;q=1, application/x;q=1, application/xxxx;q=1, application/xxxxxxx;q=1, application/xxxxxxxxx;q=1, application/xxxxxxxxxxx;q=1".to_owned(),
            "*/*;q=0.1, */*;q=0.2, application/*;q=0.3, application/*;q=0.4, application/json;q=0.5, application/json;q=0.6, application/msgpack;q=0.7, application/msgpack;q=0.8".to_owned(),
        ])),
        MsgPackAcceptPreference::PreferMsgPack
    );
    assert_eq!(
        negotiate_accept_values(&VecDeque::from([
            "application/json;a=1;q=0, application/msgpack;x=1;Q=1.000;y=2".to_owned()
        ])),
        MsgPackAcceptPreference::PreferMsgPack
    );
    assert_eq!(
        negotiate_accept_values(&VecDeque::from([
            "application/json;q=1.0000, application/msgpack;q=1.5, text/plain;q=a".to_owned()
        ])),
        MsgPackAcceptPreference::NotAcceptable
    );
    assert_eq!(
        negotiate_accept_values(&VecDeque::from([
            "application/json;q=0.4, application/msgpack;q=0.9".to_owned()
        ])),
        MsgPackAcceptPreference::PreferMsgPack
    );
    assert_eq!(
        negotiate_accept_values(&VecDeque::from([
            "application/json;q=0, application/msgpack;q=0".to_owned()
        ])),
        MsgPackAcceptPreference::NotAcceptable
    );
    assert_eq!(
        negotiate_accept_values(&VecDeque::from([
            "application/msgpack;a;qqq;q=10".to_owned()
        ])),
        MsgPackAcceptPreference::NotAcceptable
    );
    assert_eq!(
        negotiate_accept_values(&VecDeque::from([
            "application/json;q=0.5, application/*;q=0.9".to_owned()
        ])),
        MsgPackAcceptPreference::Default
    );
    assert!(vary_contains_accept_or_star("X-Foo, Accept"));
    assert!(!vary_contains_accept_or_star("X, X-Other, X-1234"));

    let mut json_end_esc: Vec<u8> = Vec::new();
    write_json_escaped_str("a\n", &mut json_end_esc);
    assert_eq!(json_end_esc, b"\"a\\n\"");

    let ext_all: CompiledExtPolicy = compile_ext_policy(&MsgPackExtPolicy::AllowAll);
    assert!(decode_msgpack_stream(&[0x01, 0x02], 64, 8, 64, false, ext_all, None).is_ok());
    for trunc in [
        &[][..],
        &[0xc4][..],
        &[0xc5, 0x00][..],
        &[0xc6, 0x00, 0x00][..],
        &[0xc4, 0x05, 0x01][..],
        &[0xc7][..],
        &[0xc8, 0x00][..],
        &[0xc9, 0x00, 0x00][..],
        &[0xc7, 0x01][..],
        &[0xc7, 0x02, 0x01, 0x00][..],
        &[0xca, 0x00][..],
        &[0xcb, 0x00][..],
        &[0xd0][..],
        &[0xd1, 0x00][..],
        &[0xd2, 0x00, 0x00][..],
        &[0xd3, 0x00, 0x00][..],
        &[0xd9][..],
        &[0xda, 0x00][..],
        &[0xdb, 0x00, 0x00][..],
        &[0xd9, 0x05, b'a'][..],
        &[0xdc, 0x00][..],
        &[0xdd, 0x00, 0x00][..],
        &[0xde, 0x00][..],
        &[0xdf, 0x00, 0x00][..],
    ] {
        assert!(decode_msgpack_stream(trunc, 64, 8, 64, true, ext_all, None).is_err());
    }

    assert!(transcode_json_to_msgpack(b"\t\r\n 1", 64, 8, 64).is_ok());
    assert!(transcode_json_to_msgpack(b"\"\\u00ab\"", 64, 8, 64).is_ok());
    assert!(transcode_json_to_msgpack(b"\"\\uD83D\\u12\"", 64, 8, 64).is_err());
    assert!(transcode_json_to_msgpack(b"1e9999999999", 64, 8, 64).is_err());
    assert!(transcode_json_to_msgpack(b"1e+", 64, 8, 64).is_err());
    assert!(transcode_json_to_msgpack(b"", 64, 8, 64).is_err());
    assert!(transcode_json_to_msgpack(b"[1", 64, 8, 64).is_err());
    assert!(transcode_json_to_msgpack(b"{\"a\":1", 64, 8, 64).is_err());
    assert!(transcode_json_to_msgpack(b"\"a\\nb\"", 64, 8, 64).is_ok());

    assert_eq!(
        codec_status_label(MsgPackCodecDecision::TranscodedRequest),
        CODEC_STATUS_TRANSCODED_REQ
    );
    assert_eq!(
        codec_status_label(MsgPackCodecDecision::Bypassed),
        CODEC_STATUS_BYPASS
    );

    let mut attr_sm: Context = Context::default();
    attr_sm.set_attribute("other", 1u8);
    assert!(find_summary_ref(&attr_sm).is_none());
    with_summary_slot_mut(&mut attr_sm, &mut |s: &mut MsgPackCodecSummary| {
        s.decision = MsgPackCodecDecision::Validated;
    });
    let shared_sum: ArcAnySendSync =
        Arc::clone(attr_sm.get_attributes().get(ATTR_MAP_KEY_SUMMARY).unwrap());
    with_summary_slot_mut(&mut attr_sm, &mut |s: &mut MsgPackCodecSummary| {
        s.decision = MsgPackCodecDecision::Bypassed;
    });
    drop(shared_sum);
    let _: Option<ArcAnySendSync> = attr_sm
        .get_mut_attributes()
        .insert(ATTR_MAP_KEY_SUMMARY.to_owned(), Arc::new(9u32));
    with_summary_slot_mut(&mut attr_sm, &mut |s: &mut MsgPackCodecSummary| {
        s.decision = MsgPackCodecDecision::Validated;
    });
    put_pending_reject(&mut attr_sm, RejectKind::BadRequest);
    let shared_pr: ArcAnySendSync = Arc::clone(
        attr_sm
            .get_attributes()
            .get(ATTR_MAP_KEY_PENDING_REJECT)
            .unwrap(),
    );
    put_pending_reject(&mut attr_sm, RejectKind::PayloadTooLarge);
    drop(shared_pr);
    let shared_pr2: ArcAnySendSync = Arc::clone(
        attr_sm
            .get_attributes()
            .get(ATTR_MAP_KEY_PENDING_REJECT)
            .unwrap(),
    );
    assert_eq!(
        take_pending_reject(&mut attr_sm),
        Some(RejectKind::PayloadTooLarge)
    );
    drop(shared_pr2);
    let _: Option<ArcAnySendSync> = attr_sm
        .get_mut_attributes()
        .insert(ATTR_MAP_KEY_PENDING_REJECT.to_owned(), Arc::new(9u32));
    put_pending_reject(&mut attr_sm, RejectKind::NotAcceptable);
    let _: Option<ArcAnySendSync> = attr_sm
        .get_mut_attributes()
        .insert(ATTR_MAP_KEY_PENDING_REJECT.to_owned(), Arc::new(9u32));
    assert!(take_pending_reject(&mut attr_sm).is_none());

    let mut attr_big: Context = Context::default();
    for i in 0..20usize {
        attr_big.set_attribute(format!("k-{i}"), i);
    }
    assert!(find_summary_ref(&attr_big).is_none());
    with_summary_slot_mut(&mut attr_big, &mut |s: &mut MsgPackCodecSummary| {
        s.decision = MsgPackCodecDecision::Validated;
    });
    assert!(find_summary_ref(&attr_big).is_some());

    let bad_slot: OnceLock<MsgPackCodecEngine> = OnceLock::new();
    assert!(
        MsgPackCodecPlugin::init_in(
            &bad_slot,
            MsgPackCodecConfig::default().with_max_payload_bytes(0)
        )
        .is_err()
    );

    let route_eng: MsgPackCodecEngine = MsgPackCodecEngine::compile(
        MsgPackCodecConfig::strict_rpc()
            .with_emit_vary_accept(false)
            .with_emit_codec_header(false)
            .with_route_rule(MsgPackRouteRule::for_prefix("/rpc"))
            .with_route_rule(
                MsgPackRouteRule::for_prefix("/api").with_mode(MsgPackCodecMode::ValidateOnly),
            )
            .with_route_rule(MsgPackRouteRule::exempt_prefix("/off"))
            .with_route_rule(MsgPackRouteRule::for_prefix("/rpc/v2/longer")),
    )
    .unwrap();
    let mut ctx_val_override: Context = Context::default();
    ctx_val_override
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/api/ok".to_owned());
    assert_eq!(
        route_eng.evaluate_request_sync(&mut ctx_val_override),
        Some(Status::Continue)
    );
    let mut ctx_off_exempt: Context = Context::default();
    ctx_off_exempt
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/off/ok".to_owned());
    assert_eq!(
        route_eng.evaluate_request_sync(&mut ctx_off_exempt),
        Some(Status::Continue)
    );
    assert_eq!(
        route_eng.apply_response(&mut ctx_off_exempt),
        Status::Continue
    );

    let mut ctx_staged_rej: Context = Context::default();
    ctx_staged_rej
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/rpc".to_owned())
        .set_body(b"plain".to_vec());
    set_req_hdr(
        ctx_staged_rej.get_mut_request(),
        CONTENT_TYPE,
        MIME_APPLICATION_JSON,
    );
    assert_eq!(route_eng.evaluate_request_sync(&mut ctx_staged_rej), None);
    assert_eq!(
        route_eng.handle_request(&mut s0, &mut ctx_staged_rej).await,
        Status::Reject
    );

    let bridge_mon: MsgPackCodecEngine =
        MsgPackCodecEngine::compile(MsgPackCodecConfig::api_bridge().with_monitor_only(true))
            .unwrap();
    let mut ctx_bmon: Context = Context::default();
    ctx_bmon
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/b".to_owned());
    set_req_hdr(
        ctx_bmon.get_mut_request(),
        HEADER_ACCEPT_LOWER,
        MIME_APPLICATION_MSGPACK,
    );
    assert_eq!(
        bridge_mon.evaluate_request_sync(&mut ctx_bmon),
        Some(Status::Continue)
    );
    ctx_bmon
        .get_mut_response()
        .set_header(CONTENT_TYPE, MIME_APPLICATION_JSON)
        .set_body(b"{\"ok\":true}");
    assert_eq!(bridge_mon.apply_response(&mut ctx_bmon), Status::Continue);
    let mut ctx_short_p: Context = Context::default();
    ctx_short_p
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/a".to_owned());
    assert_eq!(
        route_eng.evaluate_request_sync(&mut ctx_short_p),
        Some(Status::Continue)
    );
    assert_eq!(route_eng.apply_response(&mut ctx_short_p), Status::Continue);

    let mut ctx_h2_rej: Context = Context::default();
    ctx_h2_rej
        .get_mut_request()
        .set_version(HttpVersion::Http2)
        .set_method(Method::Post)
        .set_path("/rpc".to_owned())
        .set_body(b"plain".to_vec());
    set_req_hdr(
        ctx_h2_rej.get_mut_request(),
        CONTENT_TYPE,
        MIME_APPLICATION_JSON,
    );
    assert_eq!(
        route_eng.handle_request(&mut s0, &mut ctx_h2_rej).await,
        Status::Reject
    );

    let mut ctx_h2_ok: Context = Context::default();
    ctx_h2_ok
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/a".to_owned());
    assert_eq!(
        route_eng.handle_request(&mut s0, &mut ctx_h2_ok).await,
        Status::Continue
    );

    let val_only_eng: MsgPackCodecEngine = MsgPackCodecEngine::compile(
        MsgPackCodecConfig::passthrough_validate().with_emit_codec_header(false),
    )
    .unwrap();
    let mut ctx_vo: Context = Context::default();
    ctx_vo
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/p".to_owned())
        .set_body(b"{}".to_vec());
    set_req_hdr(
        ctx_vo.get_mut_request(),
        CONTENT_TYPE,
        MIME_APPLICATION_JSON,
    );
    assert_eq!(
        val_only_eng.evaluate_request_sync(&mut ctx_vo),
        Some(Status::Continue)
    );

    let bridge_no_hdr: MsgPackCodecEngine =
        MsgPackCodecEngine::compile(MsgPackCodecConfig::api_bridge().with_emit_codec_header(false))
            .unwrap();
    let mut ctx_empty_resp: Context = Context::default();
    ctx_empty_resp
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/b".to_owned());
    set_req_hdr(
        ctx_empty_resp.get_mut_request(),
        HEADER_ACCEPT_LOWER,
        MIME_APPLICATION_MSGPACK,
    );
    assert_eq!(
        bridge_no_hdr.evaluate_request_sync(&mut ctx_empty_resp),
        Some(Status::Continue)
    );
    ctx_empty_resp
        .get_mut_response()
        .set_header(CONTENT_TYPE, MIME_APPLICATION_JSON);
    assert_eq!(
        bridge_no_hdr.apply_response(&mut ctx_empty_resp),
        Status::Continue
    );

    let mut ctx_bad_json_resp: Context = Context::default();
    ctx_bad_json_resp
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/b".to_owned());
    set_req_hdr(
        ctx_bad_json_resp.get_mut_request(),
        HEADER_ACCEPT_LOWER,
        MIME_APPLICATION_MSGPACK,
    );
    assert_eq!(
        bridge_no_hdr.evaluate_request_sync(&mut ctx_bad_json_resp),
        Some(Status::Continue)
    );
    ctx_bad_json_resp
        .get_mut_response()
        .set_header(CONTENT_TYPE, MIME_APPLICATION_JSON)
        .set_body(b"{bad json");
    assert_eq!(
        bridge_no_hdr.apply_response(&mut ctx_bad_json_resp),
        Status::Continue
    );

    let mut ctx_mon_resp: Context = Context::default();
    ctx_mon_resp
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/b".to_owned());
    set_req_hdr(
        ctx_mon_resp.get_mut_request(),
        HEADER_ACCEPT_LOWER,
        MIME_APPLICATION_MSGPACK,
    );
    assert_eq!(
        monitor.evaluate_request_sync(&mut ctx_mon_resp),
        Some(Status::Continue)
    );
    ctx_mon_resp
        .get_mut_response()
        .set_header(CONTENT_TYPE, MIME_APPLICATION_JSON)
        .set_body(b"{\"ok\":true}");
    assert_eq!(monitor.apply_response(&mut ctx_mon_resp), Status::Continue);

    let mut ctx_ok_trans: Context = Context::default();
    ctx_ok_trans
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/b".to_owned());
    set_req_hdr(
        ctx_ok_trans.get_mut_request(),
        HEADER_ACCEPT_LOWER,
        MIME_APPLICATION_MSGPACK,
    );
    assert_eq!(
        bridge_no_hdr.evaluate_request_sync(&mut ctx_ok_trans),
        Some(Status::Continue)
    );
    ctx_ok_trans
        .get_mut_response()
        .set_header(CONTENT_TYPE, MIME_APPLICATION_JSON)
        .set_body(b"{\"ok\":true}");
    assert_eq!(
        bridge_no_hdr.apply_response(&mut ctx_ok_trans),
        Status::Continue
    );
}
