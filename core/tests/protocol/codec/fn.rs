use super::*;

fn literal_block(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut output: Vec<u8> = vec![0, 0];
    for &(name, value) in fields {
        let len: usize = name.len();
        assert!(len < 127 && value.len() < 127);
        if len < 7 {
            output.push(0x20 | len as u8);
        } else {
            output.push(0x27);
            output.push((len - 7) as u8);
        }
        output.extend_from_slice(name.as_bytes());
        output.push(value.len() as u8);
        output.extend_from_slice(value.as_bytes());
    }
    output
}

fn decode_test_request(payload: &[u8]) -> Result<Request, RequestError> {
    let mut request: Request = Request::default();
    let mut target: String = String::new();
    decode_qpack_request(
        payload,
        &RequestConfig::default(),
        &mut request,
        &mut target,
    )?;
    Ok(request)
}

#[test]
fn huffman_rfc_examples_decode_exactly() {
    let examples: [(&[u8], &[u8]); 3] = [
        (
            &[
                0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
            ],
            b"www.example.com",
        ),
        (&[0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf], b"no-cache"),
        (
            &[0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f],
            b"custom-key",
        ),
    ];
    for (encoded, expected) in examples {
        let mut output: Vec<u8> = Vec::new();
        decode_huffman(encoded, &mut output).unwrap();
        assert_eq!(output, expected);
    }
}

#[test]
fn huffman_all_octets_and_padding_boundaries_round_trip() {
    for length in [1usize, 2, 3, 7, 8, 9, 15, 16, 31, 32, 255, 256] {
        let input: Vec<u8> = (0..length).map(|idx: usize| (idx % 256) as u8).collect();
        let mut encoded: Vec<u8> = Vec::new();
        let mut current: u8 = 0;
        let mut filled: u8 = 0;
        for &byte in &input {
            let bits: u8 = HUFFMAN_LENGTHS[usize::from(byte)];
            let code: u32 = HUFFMAN_CODES[usize::from(byte)];
            for shift in (0..bits).rev() {
                current = (current << 1) | ((code >> shift) & 1) as u8;
                filled += 1;
                if filled == 8 {
                    encoded.push(current);
                    current = 0;
                    filled = 0;
                }
            }
        }
        if filled > 0 {
            let padding: u8 = 8 - filled;
            encoded.push((current << padding) | ((1u8 << padding) - 1));
        }
        let mut output: Vec<u8> = Vec::new();
        decode_huffman(&encoded, &mut output).unwrap();
        assert_eq!(output, input, "length={length}");
    }
    for invalid in [&[0xff][..], &[0xff, 0xff, 0xff, 0xff][..], &[0x00][..]] {
        assert!(decode_huffman(invalid, &mut Vec::new()).is_err());
    }
}

#[test]
fn qpack_rejects_negative_base_and_malformed_request_targets() {
    let normal: [(&str, &str); 4] = [
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        (":authority", "localhost"),
    ];
    let mut negative_base: Vec<u8> = literal_block(&normal);
    negative_base[1] = 0x80;
    assert!(decode_test_request(&negative_base).is_err());
    let overflow_prefix_int: [u8; 13] = [
        0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01,
    ];
    assert!(decode_test_request(&overflow_prefix_int).is_err());
    let canonical_get: Vec<u8> = vec![
        0x00, 0x00, 0xD1, 0xD7, 0xC1, 0x50, 0x09, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's',
        b't',
    ];
    let mut cached_req: Request = Request::default();
    let mut cached_target: String = String::new();
    let mut cached_pool: Vec<(String, VecDeque<String>)> = Vec::new();
    let mut cached_hn: Vec<u8> = Vec::new();
    let mut cached_hv: Vec<u8> = Vec::new();
    let mut cached_auth: String = String::new();
    let cfg_default: RequestConfig = RequestConfig::default();
    assert!(
        decode_qpack_request_cached(
            &canonical_get,
            &cfg_default,
            (&mut cached_req, &mut cached_target, &mut cached_pool),
            (&mut cached_hn, &mut cached_hv),
            &mut cached_auth,
        )
        .is_ok()
    );
    assert!(
        decode_qpack_request_cached(
            &canonical_get,
            &cfg_default,
            (&mut cached_req, &mut cached_target, &mut cached_pool),
            (&mut cached_hn, &mut cached_hv),
            &mut cached_auth,
        )
        .is_ok()
    );
    let canonical_get_other: Vec<u8> = vec![
        0x00, 0x00, 0xD1, 0xD7, 0xC1, 0x50, 0x0B, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.',
        b'o', b'r', b'g',
    ];
    assert!(
        decode_qpack_request_cached(
            &canonical_get_other,
            &cfg_default,
            (&mut cached_req, &mut cached_target, &mut cached_pool),
            (&mut cached_hn, &mut cached_hv),
            &mut cached_auth,
        )
        .is_ok()
    );
    let pseudo_after_regular: Vec<u8> =
        vec![0x00, 0x00, 0xD1, 0xD7, 0xC1, 0xFF, 0x09, 0x50, 0x01, b'a'];
    assert!(decode_test_request(&pseudo_after_regular).is_err());
    let dup_authority_fast: Vec<u8> = vec![
        0x00, 0x00, 0xD1, 0xD7, 0xC1, 0x50, 0x01, b'a', 0x50, 0x01, b'b',
    ];
    assert!(decode_test_request(&dup_authority_fast).is_err());
    let mut long_authority_fast: Vec<u8> = vec![0x00, 0x00, 0xD1, 0xD7, 0xC1, 0x50, 0x7F, 0x03];
    long_authority_fast.extend_from_slice(&[b'a'; 130]);
    assert!(decode_test_request(&long_authority_fast).is_ok());
    let dup_path_fast: Vec<u8> = vec![0x00, 0x00, 0xD1, 0xD7, 0xC1, 0x51, 0x01, b'/'];
    assert!(decode_test_request(&dup_path_fast).is_err());
    let empty_path_fast: Vec<u8> = vec![0x00, 0x00, 0xD1, 0xD7, 0x51, 0x00];
    assert!(decode_test_request(&empty_path_fast).is_err());
    let static_ge63_and_lit_ge15: Vec<u8> = vec![
        0x00, 0x00, 0xD1, 0xD7, 0xC1, 0x50, 0x81, 0x07, 0xFF, 0x09, 0x5F, 0x0E, 0x03, b'*', b'/',
        b'*', 0x5F, 0x0E, 0x81, 0x07,
    ];
    assert!(decode_test_request(&static_ge63_and_lit_ge15).is_ok());
    let lit_ge15_overflow: Vec<u8> = vec![
        0x00, 0x00, 0xD1, 0xD7, 0xC1, 0x5F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0x01,
    ];
    assert!(decode_test_request(&lit_ge15_overflow).is_err());
    let invalid: [(usize, &str); 6] = [
        (0, "GE T"),
        (1, "1https"),
        (1, "ht tp"),
        (2, "relative"),
        (2, "/path#fragment"),
        (3, "user@localhost"),
    ];
    for (index, value) in invalid {
        let mut fields: [(&str, &str); 4] = normal;
        fields[index].1 = value;
        assert!(
            decode_test_request(&literal_block(&fields)).is_err(),
            "{index}: {value}"
        );
    }
}

#[test]
fn qpack_accepts_standard_connect_without_scheme_or_path() {
    let payload: Vec<u8> =
        literal_block(&[(":method", "CONNECT"), (":authority", "localhost:443")]);
    let request: Request = decode_test_request(&payload).unwrap();
    assert_eq!(request.get_method(), &Method::Connect);
    assert_eq!(request.get_host(), "localhost:443");
}

#[test]
fn native_response_encoder_rejects_the_same_invalid_fields_as_the_shared_parser() {
    for bytes in [
        &b"HTTP/1.1 200 OK\r\nbad name: x\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nx-test: \x01\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nx-test: \0\r\n\r\n"[..],
    ] {
        assert!(parse_response_head(bytes).is_err());
        assert!(encode_h3_response_head(bytes, false, &mut Vec::new()).is_err());
    }
}

fn encode_huffman_bits(raw: &[u8]) -> Vec<u8> {
    let mut encoded: Vec<u8> = Vec::new();
    let mut current: u8 = 0;
    let mut filled: u8 = 0;
    for &byte in raw {
        let bits: u8 = HUFFMAN_LENGTHS[usize::from(byte)];
        let code: u32 = HUFFMAN_CODES[usize::from(byte)];
        for shift in (0..bits).rev() {
            current = (current << 1) | ((code >> shift) & 1) as u8;
            filled += 1;
            if filled == 8 {
                encoded.push(current);
                current = 0;
                filled = 0;
            }
        }
    }
    if filled > 0 {
        let padding: u8 = 8 - filled;
        encoded.push((current << padding) | ((1u8 << padding) - 1));
    }
    encoded
}

fn encode_qpack_int_test(flags: u8, prefix_bits: u8, mut val: u64, out: &mut Vec<u8>) {
    let max_prefix: u64 = (1u64 << prefix_bits) - 1;
    if val < max_prefix {
        out.push(flags | (val as u8));
        return;
    }
    out.push(flags | (max_prefix as u8));
    val -= max_prefix;
    while val >= 128 {
        out.push(((val as u8) & 0x7F) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

fn literal_block_any(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut out: Vec<u8> = vec![0, 0];
    for &(name, value) in fields {
        encode_qpack_int_test(0x20, 3, name.len() as u64, &mut out);
        out.extend_from_slice(name);
        encode_qpack_int_test(0x00, 7, value.len() as u64, &mut out);
        out.extend_from_slice(value);
    }
    out
}

#[test]
fn request_codec_helpers_full_coverage() {
    let mut parts_non_utf8_host: Parts = http::Request::builder()
        .uri("/a")
        .body(())
        .unwrap()
        .into_parts()
        .0;
    parts_non_utf8_host
        .headers
        .append(HOST, HeaderValue::from_bytes(b"\xff").unwrap());
    parts_non_utf8_host
        .headers
        .append(HOST, HeaderValue::from_static("second.example"));
    assert!(
        check_request_authority(&parts_non_utf8_host.headers, &parts_non_utf8_host.uri).is_err()
    );
    let mut non_utf8_single_host: HeaderMap = HeaderMap::new();
    non_utf8_single_host.insert(HOST, HeaderValue::from_bytes(b"\xff").unwrap());
    let ok_uri: Uri = Uri::from_static("https://example.com/a");
    assert!(check_request_authority(&non_utf8_single_host, &ok_uri).is_err());
    assert!(check_request_authority(&HeaderMap::new(), &Uri::from_static("/rel")).is_ok());
    let mut map: RequestHeaders = RequestHeaders::default();
    let mut seen_mask: u64 = 0;
    let mut pool: Vec<(String, VecDeque<String>)> = (0..MAX_POOLED_PROTOCOL_HEADERS + 2)
        .map(|_: usize| (String::new(), VecDeque::new()))
        .collect();
    insert_pooled_map_entry(&mut map, &mut pool, &mut seen_mask, "k", "v1");
    insert_pooled_map_entry(&mut map, &mut pool, &mut seen_mask, "k", "v2");
    insert_pooled_map_entry(&mut map, &mut pool, &mut seen_mask, "x-aa", "va");
    insert_pooled_map_entry(&mut map, &mut pool, &mut seen_mask, "x-ba", "vb");
    pool.truncate(2);
    insert_pooled_map_entry(&mut map, &mut pool, &mut seen_mask, "k", "v3");
    pool.push((
        String::new(),
        VecDeque::from(vec!["a".to_owned(), "b".to_owned()]),
    ));
    insert_pooled_map_entry(&mut map, &mut pool, &mut seen_mask, "k2", "v3");
    pool.push((String::new(), VecDeque::from(vec!["only".to_owned()])));
    insert_pooled_map_entry(&mut map, &mut pool, &mut seen_mask, "k3", "v4");
    pool.push((String::new(), VecDeque::new()));
    insert_pooled_map_entry(&mut map, &mut pool, &mut seen_mask, "k4", "v5");
    insert_pooled_empty_query_entry(&mut map, &mut pool, "empty_k");
    insert_pooled_empty_query_entry(&mut map, &mut pool, "empty_k");
    for bad in [
        "",
        "a b",
        "a\x7fb",
        "a@b",
        ":80",
        "[::1",
        "[]",
        "[::g]",
        "[::1]foo",
        "[::1]:",
        "a[b",
        "a]b",
        "a:b:c",
        "host:",
        "host:ab",
        "host:99999",
    ] {
        assert!(!is_valid_authority_value(bad), "{bad}");
    }
    for good in [
        "example.com",
        "example.com:8080",
        "[::1]",
        "[::1]:443",
        "[::ffff:127.0.0.1]",
    ] {
        assert!(is_valid_authority_value(good), "{good}");
    }
    assert!(same_authority(
        "example.com:80",
        "example.com",
        Some("http")
    ));
    assert!(!same_authority(
        "example.com:81",
        "example.com",
        Some("http")
    ));
    assert!(!same_authority(
        "example.com:80",
        "example.com",
        Some("ftp")
    ));
    assert_eq!(split_authority_port("[::1"), ("[::1", None));
    assert_eq!(split_authority_port(":80"), (":80", None));
    assert_eq!(split_authority_port("a:b:c"), ("a:b:c", None));
    let mut querys: RequestQuerys = RequestQuerys::default();
    fill_request_querys("", &mut querys);
    fill_request_querys("=skip&&a=1&flag&flag", &mut querys);
    let big_query: String = (0..=PROTOCOL_MAX_QUERY_PARAM_COUNT + 2)
        .map(|i: usize| format!("k{i}=v{i}"))
        .collect::<Vec<String>>()
        .join("&");
    fill_request_querys(&big_query, &mut querys);
    assert_eq!(parse_cgroup_v2_cpu_max("100000 100000\n"), Some(1));
    assert_eq!(parse_cgroup_v2_cpu_max("250000 100000"), Some(3));
    assert_eq!(parse_cgroup_v2_cpu_max("max 100000"), None);
    assert_eq!(parse_cgroup_v2_cpu_max("0 100000"), None);
    assert_eq!(parse_cgroup_v2_cpu_max("100000 0"), None);
    assert_eq!(parse_cgroup_v2_cpu_max("bad 100000"), None);
    assert_eq!(parse_cgroup_v2_cpu_max("100000 bad"), None);
    assert_eq!(parse_cgroup_v2_cpu_max("only_one"), None);
    assert_eq!(parse_cgroup_v2_cpu_max(""), None);
    assert_eq!(parse_cgroup_v1_cpu_quota("100000\n", "100000\n"), Some(1));
    assert_eq!(parse_cgroup_v1_cpu_quota("150000", "100000"), Some(2));
    assert_eq!(parse_cgroup_v1_cpu_quota("-1", "100000"), None);
    assert_eq!(parse_cgroup_v1_cpu_quota("100000", "0"), None);
    assert_eq!(parse_cgroup_v1_cpu_quota("bad", "100000"), None);
    assert_eq!(parse_cgroup_v1_cpu_quota("100000", "bad"), None);
    assert_eq!(resolve_effective_workers(4, Some(1)), 1);
    assert_eq!(resolve_effective_workers(4, Some(8)), 4);
    assert_eq!(resolve_effective_workers(4, None), 4);
    assert_eq!(resolve_effective_workers(0, None), 1);
    assert!(effective_worker_count(2) >= 1);
    let tmp_dir: PathBuf = temp_dir().join(format!("hyperlane_cgroup_test_{}", process::id()));
    let _: Result<(), io::Error> = fs::create_dir_all(&tmp_dir);
    let v2_path: PathBuf = tmp_dir.join("cpu.max");
    let v1_q_path: PathBuf = tmp_dir.join("cpu.cfs_quota_us");
    let v1_p_path: PathBuf = tmp_dir.join("cpu.cfs_period_us");
    let missing_path: PathBuf = tmp_dir.join("missing");
    fs::write(&v2_path, "100000 100000\n").unwrap();
    assert_eq!(
        read_cgroup_cpu_limit_from_paths(
            v2_path.to_str().unwrap(),
            missing_path.to_str().unwrap(),
            missing_path.to_str().unwrap()
        ),
        Some(1)
    );
    fs::write(&v2_path, "max 100000\n").unwrap();
    fs::write(&v1_q_path, "200000\n").unwrap();
    fs::write(&v1_p_path, "100000\n").unwrap();
    assert_eq!(
        read_cgroup_cpu_limit_from_paths(
            v2_path.to_str().unwrap(),
            v1_q_path.to_str().unwrap(),
            v1_p_path.to_str().unwrap()
        ),
        Some(2)
    );
    assert_eq!(
        read_cgroup_cpu_limit_from_paths(
            missing_path.to_str().unwrap(),
            v1_q_path.to_str().unwrap(),
            missing_path.to_str().unwrap()
        ),
        None
    );
    assert_eq!(
        read_cgroup_cpu_limit_from_paths(
            missing_path.to_str().unwrap(),
            missing_path.to_str().unwrap(),
            missing_path.to_str().unwrap()
        ),
        None
    );
    let _: Result<(), io::Error> = fs::remove_dir_all(&tmp_dir);
    assert!(contains_continue_member(
        b"\"a\\\",100-continue\", 100-continue, other"
    ));
    assert!(contains_continue_member(b"a\\b, 100-continue"));
    assert!(!contains_continue_member(b"\"a\\\",100-continue\", other"));
    assert!(contains_continue_member(b"100-continue, other"));
    assert!(is_bodyless_status(100, false));
    assert!(is_bodyless_status(204, false));
    assert!(is_bodyless_status(205, false));
    assert!(is_bodyless_status(304, false));
    assert!(is_bodyless_status(200, true));
    assert!(!is_bodyless_status(200, false));
}

#[tokio::test]
async fn response_and_pump_codec_helpers_full_coverage() {
    let std_listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = std_listener.local_addr().unwrap();
    let client_sock: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (mut srv_sock, _): (TcpStream, SocketAddr) = std_listener.accept().await.unwrap();
    srv_sock
        .write_all(b"GET / HTTP/1.0\r\nBadHeaderNoColon\r\n\r\n")
        .await
        .unwrap();
    drop(srv_sock);
    let mut h10_stream: Stream = Stream::new(client_sock, RequestConfig::default(), false);
    let mut dummy_req: Request = Request::default();
    let parse_err: RequestError = h10_stream
        .try_fill_http_request(&mut dummy_req)
        .await
        .unwrap_err();
    assert_eq!(
        h1_error_response_version(&h10_stream, &parse_err),
        Some(HttpVersion::Http1_0)
    );
    let server: Server = Server::default();
    let mut ctx: Context = Context::default();
    reply_to_request_error(
        &server,
        &mut h10_stream,
        &mut ctx,
        &RequestError::ClientDisconnected(HttpStatus::BadRequest),
        Some(HttpVersion::Http1_1),
    )
    .await;
    reply_to_request_error(
        &server,
        &mut h10_stream,
        &mut ctx,
        &parse_err,
        Some(HttpVersion::Http1_0),
    )
    .await;
    reply_to_request_error(
        &server,
        &mut h10_stream,
        &mut ctx,
        &parse_err,
        Some(HttpVersion::Http2),
    )
    .await;
    assert_eq!(find_head_end(b"HTTP/1.1 200 OK\r\n\n"), Some(18));
    assert_eq!(find_head_end(b"HTTP/1.1 200 OK\r\n\r\r\n"), Some(20));
    assert_eq!(find_head_end(b"HTTP/1.1 200 OK\r\n\rx\n\r\n"), Some(22));
    assert_eq!(find_head_end(b"HTTP/1.1 200 OK\r\na\n\r\n"), Some(21));
    assert_eq!(find_head_end(b"HTTP/1.1 200 OK\r\nX: 1\r\n"), None);
    let mut digits_buf: [MaybeUninit<u8>; B_20] = [const { MaybeUninit::uninit() }; B_20];
    assert_eq!(format_usize_digits(0, &mut digits_buf), b"0");
    assert_eq!(format_usize_digits(123_456, &mut digits_buf), b"123456");
    assert!(parse_response_head(b"HTTP/1.1 abc\r\n\r\n").is_err());
    assert!(parse_response_head(b"HTTP/1.1 200 OK\r\n: v\r\n\r\n").is_err());
    let mut bad_cl_map: HeaderMap = HeaderMap::new();
    bad_cl_map.insert(CONTENT_LENGTH, HeaderValue::from_bytes(b"\xff").unwrap());
    assert!(parse_content_length(&bad_cl_map).is_err());
    let mut bad_conn_map: HeaderMap = HeaderMap::new();
    bad_conn_map.insert(CONNECTION, HeaderValue::from_bytes(b"\xff").unwrap());
    assert!(!connection_nominates(&bad_conn_map, "x-foo"));
    PROTOCOL_HEADER_POOL
        .with(|p: &RefCell<Vec<(String, VecDeque<String>)>>| p.borrow_mut().clear());
    let mut edge_ctx: Context = Context::default();
    let mut wide_hdr_dq: VecDeque<String> = VecDeque::with_capacity(B_4 + 4);
    wide_hdr_dq.push_back("v".to_owned());
    let mut wide_dq: VecDeque<String> = VecDeque::with_capacity(B_4 + 4);
    wide_dq.push_back("v".to_owned());
    edge_ctx.get_mut_request().get_mut_headers().insert(
        "k".repeat(MAX_POOLED_STRING_CAPACITY + 4),
        VecDeque::from(vec!["v".to_owned()]),
    );
    edge_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert("wide".to_owned(), wide_hdr_dq);
    edge_ctx.get_mut_request().get_mut_headers().insert(
        "bigval".to_owned(),
        VecDeque::from(vec!["v".repeat(MAX_POOLED_STRING_CAPACITY + 4)]),
    );
    edge_ctx.get_mut_request().get_mut_querys().insert(
        "k".repeat(MAX_POOLED_STRING_CAPACITY + 4),
        VecDeque::from(vec!["v".to_owned()]),
    );
    edge_ctx
        .get_mut_request()
        .get_mut_querys()
        .insert("wide".to_owned(), wide_dq);
    edge_ctx.get_mut_request().get_mut_querys().insert(
        "bigval".to_owned(),
        VecDeque::from(vec!["v".repeat(MAX_POOLED_STRING_CAPACITY + 4)]),
    );
    return_pooled_context(edge_ctx);
    for _ in 0..MAX_POOLED_CONTEXTS + 2 {
        let mut pctx: Context = Context::default();
        pctx.get_mut_request()
            .get_mut_querys()
            .insert("q".to_owned(), VecDeque::from(vec!["v".to_owned()]));
        return_pooled_context(pctx);
    }
    let mut big_ctx: Context = Context::default();
    for i in 0..MAX_POOLED_PROTOCOL_HEADERS + 2 {
        big_ctx
            .get_mut_request()
            .get_mut_headers()
            .insert(format!("h{i}"), VecDeque::from(vec!["v".to_owned()]));
        big_ctx
            .get_mut_request()
            .get_mut_querys()
            .insert(format!("q{i}"), VecDeque::from(vec!["v".to_owned()]));
    }
    big_ctx
        .get_mut_request()
        .get_mut_body()
        .reserve(MAX_POOLED_BUFFER_CAPACITY + 16);
    big_ctx
        .get_mut_request()
        .get_mut_path()
        .reserve(MAX_POOLED_STRING_CAPACITY + 16);
    big_ctx
        .get_mut_request()
        .get_mut_host()
        .reserve(MAX_POOLED_STRING_CAPACITY + 16);
    for i in 0..MAX_POOLED_PROTOCOL_HEADERS + 2 {
        big_ctx.get_mut_response().set_header(format!("rh{i}"), "v");
    }
    big_ctx
        .get_mut_response()
        .get_mut_reason_phrase()
        .reserve(MAX_POOLED_STRING_CAPACITY + 16);
    big_ctx
        .get_mut_response()
        .get_mut_body()
        .reserve(MAX_POOLED_BUFFER_CAPACITY + 16);
    return_pooled_context(big_ctx);
    return_target_buffer(String::new());
    return_target_buffer(String::with_capacity(MAX_POOLED_STRING_CAPACITY + 16));
    for _ in 0..MAX_POOLED_CONTEXTS + 2 {
        return_target_buffer(String::with_capacity(16));
    }
    let big_rp: Vec<(String, String)> = vec![
        ("k".repeat(MAX_POOLED_STRING_CAPACITY + 4), "v".to_owned()),
        ("k".to_owned(), "v".repeat(MAX_POOLED_STRING_CAPACITY + 4)),
    ];
    return_route_param_entries(big_rp.into_iter());
    let many_rp: Vec<(String, String)> = (0..MAX_POOLED_PROTOCOL_HEADERS + 4)
        .map(|i: usize| (format!("k{i}"), format!("v{i}")))
        .collect();
    return_route_param_entries(many_rp.into_iter());
    let dummy_arc: ArcAnySendSync = Arc::new(1u8);
    let edge_attrs: Vec<(String, ArcAnySendSync)> = vec![
        (String::new(), Arc::clone(&dummy_arc)),
        (
            "k".repeat(MAX_POOLED_STRING_CAPACITY + 4),
            Arc::clone(&dummy_arc),
        ),
    ];
    return_attr_entries(edge_attrs.into_iter());
    let many_attrs: Vec<(String, ArcAnySendSync)> = (0..MAX_POOLED_PROTOCOL_HEADERS + 4)
        .map(|i: usize| (format!("a{i}"), Arc::clone(&dummy_arc)))
        .collect();
    return_attr_entries(many_attrs.into_iter());
    let mut timer_slot: Option<Pin<Box<Sleep>>> = None;
    let r_now: Option<u8> = poll_with_reused_timeout(
        pin!(async { 7u8 }),
        &mut timer_slot,
        Duration::from_millis(50),
    )
    .await;
    assert_eq!(r_now, Some(7u8));
    let r_soon: Option<()> = poll_with_reused_timeout(
        pin!(sleep(Duration::from_millis(5))),
        &mut timer_slot,
        Duration::from_millis(500),
    )
    .await;
    assert_eq!(r_soon, Some(()));
    let r_zero: Option<()> = poll_with_reused_timeout(
        pin!(sleep(Duration::from_millis(500))),
        &mut timer_slot,
        Duration::ZERO,
    )
    .await;
    assert_eq!(r_zero, None);
    let mut short_timer: Option<Pin<Box<Sleep>>> = Some(Box::pin(sleep(Duration::from_millis(5))));
    let r_reset: Option<()> = poll_with_reused_timeout(
        pin!(sleep(Duration::from_millis(20))),
        &mut short_timer,
        Duration::from_millis(500),
    )
    .await;
    assert_eq!(r_reset, Some(()));
    let r_to: Option<()> = poll_with_reused_timeout(
        pin!(sleep(Duration::from_millis(500))),
        &mut timer_slot,
        Duration::from_millis(5),
    )
    .await;
    assert_eq!(r_to, None);
}

#[test]
fn qpack_decoder_and_encoder_full_coverage() {
    let mut huf_out: Vec<u8> = Vec::new();
    decode_huffman(b"", &mut huf_out).unwrap();
    assert!(huf_out.is_empty());
    let bad_branch_pad: [u8; 4] = [0x00, 0x00, 0x00, 0x7e];
    assert!(decode_huffman(&bad_branch_pad, &mut huf_out).is_err());
    let sub_leaf_trunc: Vec<u8> = vec![0x03, 0xf8];
    assert!(decode_huffman(&sub_leaf_trunc, &mut huf_out).is_err());
    let sub_leaf_trunc2: [u8; 3] = [0x00, 0x3f, 0xff];
    assert!(decode_huffman(&sub_leaf_trunc2, &mut huf_out).is_err());
    let sub_branch_trunc: [u8; 4] = [0x00, 0x2e, 0x7f, 0xff];
    assert!(decode_huffman(&sub_branch_trunc, &mut huf_out).is_err());
    let mut varint_buf: Vec<u8> = Vec::new();
    encode_varint(2_000_000_000, &mut varint_buf);
    assert_eq!(decode_varint(&varint_buf), Some((2_000_000_000, 8)));
    assert!(decode_test_request(&[0]).is_err());
    assert!(decode_test_request(&[1, 0]).is_err());
    assert!(decode_test_request(&[0, 1]).is_err());
    let mut shift_overflow: Vec<u8> = vec![0xFF];
    shift_overflow.extend_from_slice(&[0x80; 11]);
    shift_overflow.push(0x01);
    assert!(decode_test_request(&shift_overflow).is_err());
    assert!(decode_test_request(&[0, 0, 0x80]).is_err());
    assert!(decode_test_request(&[0, 0, 0x40]).is_err());
    assert!(decode_test_request(&[0, 0, 0x10]).is_err());
    let bad_pseudo_utf8: Vec<u8> = literal_block_any(&[(b":\xff", b"v")]);
    assert!(decode_test_request(&bad_pseudo_utf8).is_err());
    let empty_hdr_name: Vec<u8> = literal_block_any(&[(b"", b"v")]);
    assert!(decode_test_request(&empty_hdr_name).is_err());
    let upper_hdr_name: Vec<u8> = literal_block_any(&[(b"X-Up", b"v")]);
    assert!(decode_test_request(&upper_hdr_name).is_err());
    let ctrl_hdr_val: Vec<u8> = literal_block_any(&[(b"x-a", b"\x01")]);
    assert!(decode_test_request(&ctrl_hdr_val).is_err());
    let del_hdr_val: Vec<u8> = literal_block_any(&[(b"x-a", b"\x7f")]);
    assert!(decode_test_request(&del_hdr_val).is_err());
    let pseudo_after_reg: Vec<u8> = literal_block_any(&[
        (b":method", b"GET"),
        (b":scheme", b"http"),
        (b":path", b"/"),
        (b":authority", b"localhost"),
        (b"x-a", b"1\t2"),
        (b":method", b"GET"),
    ]);
    assert!(decode_test_request(&pseudo_after_reg).is_err());
    let long_val_200: Vec<u8> = vec![b'a'; 200];
    let mut multi_byte_int_block: Vec<u8> = literal_block_any(&[
        (b":method", b"GET"),
        (b":scheme", b"http"),
        (b":path", b"/?a=1&=skip&&flag&flag"),
        (b":authority", b"localhost"),
        (b"x-tab", b"1\t2"),
        (b"x-long", &long_val_200),
        (b"te", b"trailers"),
        (b"expect", b"other"),
    ]);
    let mut req: Request = Request::default();
    let mut target: String = String::new();
    req.set_path("/dirty".to_owned());
    decode_qpack_request(
        &multi_byte_int_block,
        &RequestConfig::default(),
        &mut req,
        &mut target,
    )
    .unwrap();
    req.reset();
    req.set_host("dirty".to_owned());
    decode_qpack_request(
        &multi_byte_int_block,
        &RequestConfig::default(),
        &mut req,
        &mut target,
    )
    .unwrap();
    req.reset();
    req.get_mut_headers()
        .insert("dirty".to_owned(), VecDeque::from(vec!["1".to_owned()]));
    decode_qpack_request(
        &multi_byte_int_block,
        &RequestConfig::default(),
        &mut req,
        &mut target,
    )
    .unwrap();
    req.reset();
    req.get_mut_querys()
        .insert("dirty".to_owned(), VecDeque::from(vec!["1".to_owned()]));
    decode_qpack_request(
        &multi_byte_int_block,
        &RequestConfig::default(),
        &mut req,
        &mut target,
    )
    .unwrap();
    req.reset();
    req.set_body(b"dirty".to_vec());
    decode_qpack_request(
        &multi_byte_int_block,
        &RequestConfig::default(),
        &mut req,
        &mut target,
    )
    .unwrap();
    multi_byte_int_block.clear();
    for m in [
        "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "TRACE", "PURGE",
    ] {
        let p: &str = if m == "OPTIONS" { "*" } else { "/" };
        let blk: Vec<u8> = literal_block(&[
            (":method", m),
            (":scheme", "https"),
            (":path", p),
            (":authority", "localhost"),
        ]);
        assert!(decode_test_request(&blk).is_ok(), "{m}");
    }
    let bad_opt_star: Vec<u8> = literal_block(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "*"),
        (":authority", "localhost"),
    ]);
    assert!(decode_test_request(&bad_opt_star).is_err());
    for bad_case in [
        literal_block(&[
            (":method", "GET"),
            (":method", "POST"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "a"),
        ]),
        literal_block(&[
            (":method", ""),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "a"),
        ]),
        literal_block(&[
            (":method", "GET"),
            (":scheme", "http"),
            (":scheme", "https"),
            (":path", "/"),
            (":authority", "a"),
        ]),
        literal_block(&[
            (":method", "GET"),
            (":scheme", "ws"),
            (":scheme", "wss"),
            (":path", "/"),
            (":authority", "a"),
        ]),
        literal_block(&[
            (":method", "GET"),
            (":scheme", ""),
            (":path", "/"),
            (":authority", "a"),
        ]),
        literal_block(&[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":path", "/b"),
            (":authority", "a"),
        ]),
        literal_block(&[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", ""),
            (":authority", "a"),
        ]),
        literal_block(&[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "a"),
            (":authority", "b"),
        ]),
        literal_block(&[(":status", "200")]),
        literal_block(&[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "a"),
            ("connection", "close"),
        ]),
        literal_block(&[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "a"),
            ("te", "gzip"),
        ]),
        literal_block(&[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "a"),
            ("host", "a"),
            ("host", "a"),
        ]),
        literal_block(&[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "a"),
            ("host", "b"),
        ]),
        literal_block(&[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "a"),
            ("content-length", "1"),
            ("content-length", "1"),
        ]),
        literal_block(&[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "a"),
            ("content-length", ""),
        ]),
        literal_block(&[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "a"),
            ("content-length", "abc"),
        ]),
        literal_block(&[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "a"),
            ("content-length", "99999999999999999999999"),
        ]),
        literal_block(&[
            (":method", "CONNECT"),
            (":path", "/"),
            (":authority", "a:443"),
        ]),
        literal_block(&[
            (":method", "CONNECT"),
            (":scheme", "https"),
            (":authority", "a:443"),
        ]),
        literal_block(&[(":method", "CONNECT")]),
        literal_block(&[(":method", "GET"), (":scheme", "ws"), (":authority", "a")]),
        literal_block(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "a"),
        ]),
        literal_block(&[(":method", "GET"), (":path", "/"), (":authority", "a")]),
    ] {
        assert!(decode_test_request(&bad_case).is_err());
    }
    let valid_custom_scheme_blk: Vec<u8> = literal_block_any(&[
        (b":method", b"GET"),
        (b":scheme", b"coap+tcp"),
        (b":path", b"/"),
        (b":authority", b"localhost"),
    ]);
    assert!(decode_test_request(&valid_custom_scheme_blk).is_ok());
    let long_scheme: String = "a".repeat(65);
    let long_scheme_blk: Vec<u8> = literal_block_any(&[
        (b":method", b"GET"),
        (b":scheme", long_scheme.as_bytes()),
        (b":path", b"/"),
        (b":authority", b"localhost"),
    ]);
    assert!(decode_test_request(&long_scheme_blk).is_err());
    let long_name: String = format!("x-{}", "k".repeat(140));
    let long_name_blk: Vec<u8> = literal_block_any(&[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":path", b"/"),
        (b":authority", b"localhost"),
        (long_name.as_bytes(), b"ok"),
    ]);
    assert!(decode_test_request(&long_name_blk).is_ok());
    let mut trunc_name_blk: Vec<u8> = vec![0, 0, 0xD1, 0xD7, 0xC1, 0x27];
    assert!(decode_test_request(&trunc_name_blk).is_err());
    trunc_name_blk.clear();
    let long_host: String = "a".repeat(140);
    let long_auth_blk: Vec<u8> = literal_block_any(&[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":path", b"/"),
        (b":authority", long_host.as_bytes()),
        (b"host", long_host.as_bytes()),
    ]);
    assert_eq!(
        decode_test_request(&long_auth_blk).unwrap().get_host(),
        &long_host
    );
    let host_only_blk: Vec<u8> = literal_block(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        ("host", "only-host.example"),
    ]);
    assert_eq!(
        decode_test_request(&host_only_blk).unwrap().get_host(),
        "only-host.example"
    );
    let mut huf_blk: Vec<u8> = vec![0, 0];
    let huf_name: Vec<u8> = encode_huffman_bits(b"x-huf");
    let huf_val: Vec<u8> = encode_huffman_bits(b"val");
    huf_blk.push(0xC0 | 17);
    huf_blk.push(0xC0 | 23);
    huf_blk.push(0xC0 | 1);
    huf_blk.push(0x50);
    huf_blk.push(9);
    huf_blk.extend_from_slice(b"localhost");
    encode_qpack_int_test(0x28, 3, huf_name.len() as u64, &mut huf_blk);
    huf_blk.extend_from_slice(&huf_name);
    encode_qpack_int_test(0x80, 7, huf_val.len() as u64, &mut huf_blk);
    huf_blk.extend_from_slice(&huf_val);
    assert!(decode_test_request(&huf_blk).is_ok());
    let mut lim_cfg: RequestConfig = RequestConfig::default();
    lim_cfg
        .set_max_header_count(1)
        .set_max_header_key_size(4)
        .set_max_header_value_size(4)
        .set_max_path_size(5)
        .set_max_body_size(4);
    let blk_many: Vec<u8> = literal_block(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        (":authority", "a"),
        ("a", "1"),
        ("b", "2"),
    ]);
    assert!(matches!(
        decode_qpack_request(&blk_many, &lim_cfg, &mut req, &mut target),
        Err(RequestError::TooManyHeaders(_))
    ));
    lim_cfg.set_max_header_count(10);
    let blk_key: Vec<u8> = literal_block(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        (":authority", "a"),
        ("x-long-key", "1"),
    ]);
    assert!(matches!(
        decode_qpack_request(&blk_key, &lim_cfg, &mut req, &mut target),
        Err(RequestError::HeaderKeyTooLong(_))
    ));
    lim_cfg.set_max_header_key_size(32);
    let blk_val: Vec<u8> = literal_block(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        (":authority", "a"),
        ("x-k", "123456"),
    ]);
    assert!(matches!(
        decode_qpack_request(&blk_val, &lim_cfg, &mut req, &mut target),
        Err(RequestError::HeaderValueTooLong(_))
    ));
    lim_cfg.set_max_header_value_size(64);
    let blk_path: Vec<u8> = literal_block(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/too-long-path"),
        (":authority", "a"),
    ]);
    assert!(matches!(
        decode_qpack_request(&blk_path, &lim_cfg, &mut req, &mut target),
        Err(RequestError::PathTooLong(_))
    ));
    let mut low_h3_cfg: RequestConfig = RequestConfig::default();
    low_h3_cfg
        .set_max_header_count(DEFAULT_LOW_SECURITY_MAX_HEADER_COUNT)
        .set_max_header_key_size(DEFAULT_LOW_SECURITY_MAX_HEADER_KEY_SIZE)
        .set_max_header_value_size(DEFAULT_LOW_SECURITY_MAX_HEADER_VALUE_SIZE)
        .set_max_path_size(DEFAULT_LOW_SECURITY_MAX_PATH_SIZE)
        .set_max_body_size(DEFAULT_LOW_SECURITY_MAX_BODY_SIZE);
    let big_q_path: String = format!(
        "/?{}",
        (0..=PROTOCOL_MAX_QUERY_PARAM_COUNT + 2)
            .map(|i: usize| format!("k{i}=v{i}"))
            .collect::<Vec<String>>()
            .join("&")
    );
    let blk_low: Vec<u8> = literal_block_any(&[
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":path", big_q_path.as_bytes()),
        (b":authority", b"localhost"),
        (b"content-length", b"999"),
    ]);
    decode_qpack_request(&blk_low, &low_h3_cfg, &mut req, &mut target).unwrap();
    let mut out: Vec<u8> = Vec::new();
    let h3_w0: Vec<u8> = [
        FAST_PROTOCOL_H3_200_PREFIX,
        b"0",
        FAST_PROTOCOL_DEFAULT_SUFFIX,
    ]
    .concat();
    let h11_w5: Vec<u8> = [
        FAST_PROTOCOL_H11_200_PREFIX,
        b"5",
        FAST_PROTOCOL_DEFAULT_SUFFIX,
    ]
    .concat();
    assert!(try_encode_fast_h3_200_wire(&h3_w0, false, &mut out).is_some());
    assert!(try_encode_fast_h3_200_wire(&h11_w5, true, &mut out).is_some());
    assert!(
        try_encode_fast_h3_200_wire(
            &[FAST_PROTOCOL_H3_200_PREFIX, b"x"].concat(),
            false,
            &mut out
        )
        .is_none()
    );
    assert!(
        try_encode_fast_h3_200_wire(
            &[FAST_PROTOCOL_H3_200_PREFIX, b"12"].concat(),
            false,
            &mut out
        )
        .is_none()
    );
    assert!(encode_h3_response_head(&h3_w0, false, &mut out).is_ok());
    assert!(encode_h3_response_head(&h11_w5, true, &mut out).is_ok());
    assert!(
        encode_h3_response_head(
            &[FAST_PROTOCOL_H3_200_PREFIX, FAST_PROTOCOL_DEFAULT_SUFFIX].concat(),
            false,
            &mut out
        )
        .is_err()
    );
    assert!(
        encode_h3_response_head(
            &[
                FAST_PROTOCOL_H3_200_PREFIX,
                b"123456789012345678901",
                FAST_PROTOCOL_DEFAULT_SUFFIX
            ]
            .concat(),
            false,
            &mut out
        )
        .is_err()
    );
    assert!(
        encode_h3_response_head(
            &[
                FAST_PROTOCOL_H3_200_PREFIX,
                b"1a",
                FAST_PROTOCOL_DEFAULT_SUFFIX
            ]
            .concat(),
            false,
            &mut out
        )
        .is_err()
    );
    let mut bad_r: Response = Response::default();
    bad_r.set_status_code(99);
    assert!(
        encode_h3_response_direct(&bad_r, false, false, &mut out)
            .unwrap()
            .is_err()
    );
    for (st, body_len, head_call, req_head) in [
        (200usize, 0usize, false, false),
        (200, 5, false, true),
        (200, 0, true, false),
        (200, 5, true, false),
        (100, 0, false, false),
        (103, 0, false, false),
        (204, 0, false, false),
        (205, 0, false, false),
        (206, 5, false, false),
        (302, 0, false, false),
        (304, 0, false, false),
        (400, 0, false, false),
        (403, 0, false, false),
        (404, 0, false, false),
        (421, 0, false, false),
        (425, 0, false, false),
        (500, 0, false, false),
        (503, 0, false, false),
        (201, 5, false, false),
    ] {
        let mut r: Response = Response::default();
        r.set_status_code(st);
        r.set_body(vec![b'a'; body_len]);
        assert!(
            encode_h3_response_direct(&r, head_call, req_head, &mut out)
                .unwrap()
                .is_ok()
        );
    }
    let mut h3_nom: Response = Response::default();
    h3_nom.set_header(CONNECTION, "keep-alive, close, , x-nom");
    assert!(encode_h3_response_direct(&h3_nom, false, false, &mut out).is_none());
    let mut h3_ce: Response = Response::default();
    h3_ce.set_header(CONTENT_ENCODING, "gzip");
    assert!(encode_h3_response_direct(&h3_ce, false, false, &mut out).is_none());
    let mut h3_te: Response = Response::default();
    h3_te.set_header(TRANSFER_ENCODING, "chunked");
    assert!(encode_h3_response_direct(&h3_te, false, false, &mut out).is_none());
    let mut h3_rich: Response = Response::default();
    let long_upper: String = format!("X-{}", "A".repeat(70));
    {
        let hdrs: &mut ResponseHeaders = h3_rich.get_mut_headers();
        hdrs.insert("x-empty".to_owned(), VecDeque::new());
        hdrs.insert(
            CONNECTION.to_owned(),
            VecDeque::from(vec!["keep-alive, close, ".to_owned()]),
        );
        hdrs.insert(
            CONTENT_ENCODING.to_owned(),
            VecDeque::from(vec!["unknown-codec".to_owned()]),
        );
        hdrs.insert(":status".to_owned(), VecDeque::from(vec!["200".to_owned()]));
        hdrs.insert(String::new(), VecDeque::from(vec!["empty-name".to_owned()]));
        for hbh in [KEEP_ALIVE, PROXY_CONNECTION, UPGRADE, TE, TRAILER_HEADER] {
            hdrs.insert(hbh.to_owned(), VecDeque::from(vec!["v".to_owned()]));
        }
        hdrs.insert("bad name".to_owned(), VecDeque::from(vec!["ok".to_owned()]));
        hdrs.insert(
            CONTENT_LENGTH.to_owned(),
            VecDeque::from(vec!["10".to_owned()]),
        );
        hdrs.insert(
            "x-len-twelve".to_owned(),
            VecDeque::from(vec!["v".to_owned()]),
        );
        hdrs.insert(
            "x-len-fourteen".to_owned(),
            VecDeque::from(vec!["v".to_owned()]),
        );
        hdrs.insert(
            "x-len-sixteen-16".to_owned(),
            VecDeque::from(vec!["v".to_owned()]),
        );
        hdrs.insert(
            "x-len-seventeen-7".to_owned(),
            VecDeque::from(vec!["v".to_owned()]),
        );
        hdrs.insert(
            CONTENT_TYPE.to_owned(),
            VecDeque::from(vec![
                STATIC_CT_HTML_UTF8.to_owned(),
                "text/plain".to_owned(),
                "text/plain;charset=utf-8".to_owned(),
                "application/json".to_owned(),
                "application/custom".to_owned(),
            ]),
        );
        hdrs.insert(
            SET_COOKIE.to_owned(),
            VecDeque::from(vec!["a=1".to_owned()]),
        );
        hdrs.insert(
            LOCATION.to_owned(),
            VecDeque::from(vec!["/next".to_owned()]),
        );
        hdrs.insert(
            SERVER.to_owned(),
            VecDeque::from(vec!["hyperlane".to_owned()]),
        );
        hdrs.insert(
            DATE.to_owned(),
            VecDeque::from(vec!["Mon, 01 Jan 2026 00:00:00 GMT".to_owned()]),
        );
        hdrs.insert(
            "x-low".to_owned(),
            VecDeque::from(vec![
                "ok\tval".to_owned(),
                "\x01bad".to_owned(),
                "\x7fbad".to_owned(),
                "a".repeat(300),
            ]),
        );
        hdrs.insert(
            "X-Mixed".to_owned(),
            VecDeque::from(vec!["ok".to_owned(), "\x01bad".to_owned()]),
        );
        hdrs.insert(
            long_upper.clone(),
            VecDeque::from(vec!["ok".to_owned(), "\x01bad".to_owned()]),
        );
    }
    h3_rich.set_body(b"hello");
    assert!(
        encode_h3_response_direct(&h3_rich, false, false, &mut out)
            .unwrap()
            .is_ok()
    );
    let mut h3_sse: Response = Response::default();
    h3_sse.set_header(CONTENT_TYPE, "text/event-stream; charset=utf-8");
    assert!(
        encode_h3_response_direct(&h3_sse, false, false, &mut out)
            .unwrap()
            .is_ok()
    );
    let mut h3_noct: Response = Response::default();
    h3_noct.set_header("x-a", "1");
    assert!(
        encode_h3_response_direct(&h3_noct, true, true, &mut out)
            .unwrap()
            .is_ok()
    );
    for bad in [
        &b""[..],
        &b"NOPE 200\r\n\r\n"[..],
        &b"HTTP/1.1\r\n\r\n"[..],
        &b"HTTP/1.1 xx\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nNoColon\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nContent-Length: bad\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n"[..],
    ] {
        assert!(encode_h3_response_head(bad, false, &mut out).is_err());
    }
    let mut big_h3_head: String = String::from(
        "HTTP/1.1 200 OK\r\nConnection: , keep-alive, close, n1, n2, n3, n4, n5, n6, n7, n8, n9\r\nKeep-Alive: timeout=5\r\nn1: drop\r\nn9: drop\r\nContent-Length: 5\r\nContent-Length: 5\r\n",
    );
    big_h3_head.push_str(&format!("{long_upper}: v\r\n"));
    for i in 0..35 {
        big_h3_head.push_str(&format!("x-h{i}: v{i}\r\n"));
    }
    big_h3_head.push_str("\r\n");
    assert!(encode_h3_response_head(big_h3_head.as_bytes(), false, &mut out).is_ok());
    assert!(
        encode_h3_response_head(
            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
            false,
            &mut out
        )
        .is_ok()
    );
}

#[test]
fn protocol_reused_headers_qpack_swar_and_slot_reset_full_coverage() {
    let low_cfg: RequestConfig = RequestConfig::low_security();
    let mut local_pool: Vec<(String, VecDeque<String>)> = Vec::new();
    let mut req: Request = Request::default();
    let mut target: String = String::new();
    let mut hpack_tbl: HpackDynamicTable = HpackDynamicTable::new(4096);
    let mut block_many: Vec<u8> = vec![0x82, 0x87, 0x44, 0x05, b'/', b'm', b'a', b'n', b'y'];
    for i in 0..18usize {
        let name: String = format!("x-h{i}");
        let val: String = format!("v{i}");
        block_many.push(0x00);
        encode_prefix_int(0x00, 7, name.len() as u64, &mut block_many);
        block_many.extend_from_slice(name.as_bytes());
        encode_prefix_int(0x00, 7, val.len() as u64, &mut block_many);
        block_many.extend_from_slice(val.as_bytes());
    }
    let mut last_valid_authority: String = String::new();
    let _: H2DecodedRequestMeta = decode_hpack_request(
        &block_many,
        &low_cfg,
        65_536,
        &mut hpack_tbl,
        (&mut req, &mut target, &mut local_pool),
        &mut last_valid_authority,
    )
    .unwrap();
    assert!(req.get_headers().len() > MAX_PROTOCOL_REUSED_HEADERS);
    let mut block_small: Vec<u8> = vec![0x82, 0x87, 0x44, 0x06, b'/', b's', b'm', b'a', b'l', b'l'];
    for (name, val) in [("x-keep", "v1"), ("x-keep", "v2"), ("x-stale", "old")] {
        block_small.push(0x00);
        encode_prefix_int(0x00, 7, name.len() as u64, &mut block_small);
        block_small.extend_from_slice(name.as_bytes());
        encode_prefix_int(0x00, 7, val.len() as u64, &mut block_small);
        block_small.extend_from_slice(val.as_bytes());
    }
    let _: H2DecodedRequestMeta = decode_hpack_request(
        &block_small,
        &low_cfg,
        65_536,
        &mut hpack_tbl,
        (&mut req, &mut target, &mut local_pool),
        &mut last_valid_authority,
    )
    .unwrap();
    assert_eq!(req.try_get_header("x-keep").unwrap().len(), 2);
    local_pool.push((String::new(), VecDeque::new()));
    local_pool.push((
        String::new(),
        VecDeque::from(["a".to_owned(), "b".to_owned()]),
    ));
    let mut block_reuse: Vec<u8> = vec![0x82, 0x87, 0x44, 0x06, b'/', b's', b'm', b'a', b'l', b'l'];
    for (name, val) in [
        ("x-keep", "one"),
        ("x-keep", "two"),
        ("x-n1", "1"),
        ("x-n2", "2"),
        ("x-n3", "3"),
        ("x-n4", "4"),
        ("x-n5", "5"),
        ("x-n1", "1b"),
        ("x-n5", "5b"),
    ] {
        block_reuse.push(0x00);
        encode_prefix_int(0x00, 7, name.len() as u64, &mut block_reuse);
        block_reuse.extend_from_slice(name.as_bytes());
        encode_prefix_int(0x00, 7, val.len() as u64, &mut block_reuse);
        block_reuse.extend_from_slice(val.as_bytes());
    }
    let _: H2DecodedRequestMeta = decode_hpack_request(
        &block_reuse,
        &low_cfg,
        65_536,
        &mut hpack_tbl,
        (&mut req, &mut target, &mut local_pool),
        &mut last_valid_authority,
    )
    .unwrap();
    assert_eq!(
        req.try_get_header("x-keep").unwrap(),
        VecDeque::from(["one".to_owned(), "two".to_owned()])
    );
    assert!(req.try_get_header("x-stale").is_none());
    assert_eq!(
        req.try_get_header("x-n1").unwrap(),
        VecDeque::from(["1".to_owned(), "1b".to_owned()])
    );
    assert_eq!(
        req.try_get_header("x-n5").unwrap(),
        VecDeque::from(["5".to_owned(), "5b".to_owned()])
    );
    let mut empty_vals_headers: RequestHeaders = req.get_headers().clone();
    empty_vals_headers.insert("x-empty".to_owned(), VecDeque::new());
    let mut mask: u32 = 0;
    assert!(try_update_reused_protocol_header(
        &mut empty_vals_headers,
        &mut mask,
        "x-empty",
        "filled",
    ));
    let mut over_pool: Vec<(String, VecDeque<String>)> = Vec::new();
    push_protocol_entry_to_pool(
        &mut over_pool,
        (
            "k".repeat(MAX_POOLED_STRING_CAPACITY + 2),
            VecDeque::from(["v".to_owned()]),
        ),
    );
    push_protocol_entry_to_pool(
        &mut over_pool,
        ("k".to_owned(), VecDeque::with_capacity(B_4 + 4)),
    );
    push_protocol_entry_to_pool(
        &mut over_pool,
        (
            "k".to_owned(),
            VecDeque::from(["v".repeat(MAX_POOLED_STRING_CAPACITY + 2)]),
        ),
    );
    assert!(over_pool.is_empty());
    let mut full_pool: Vec<(String, VecDeque<String>)> = (0..MAX_POOLED_PROTOCOL_HEADERS)
        .map(|_: usize| (String::new(), VecDeque::new()))
        .collect();
    push_protocol_entry_to_pool(&mut full_pool, ("k".to_owned(), VecDeque::new()));
    assert_eq!(full_pool.len(), MAX_POOLED_PROTOCOL_HEADERS);
    let mut name_scratch: Vec<u8> = Vec::new();
    let mut val_scratch: Vec<u8> = Vec::new();
    let mut qpack_req: Request = Request::default();
    for i in 0..18usize {
        qpack_req
            .get_mut_headers()
            .insert(format!("x-q{i}"), VecDeque::from([format!("v{i}")]));
    }
    let mut qpack_payload: Vec<u8> = vec![0x00, 0x00, 0xD1, 0xD7, 0xC1];
    qpack_payload.push(0x50);
    qpack_payload.push(11);
    qpack_payload.extend_from_slice(b"example.com");
    qpack_payload.push(0x20 | 5);
    qpack_payload.extend_from_slice(b"x-utf");
    let utf8_val: &[u8] = "é12345678".as_bytes();
    qpack_payload.push(utf8_val.len() as u8);
    qpack_payload.extend_from_slice(utf8_val);
    let _: H3DecodedRequestMeta = decode_qpack_request_with_scratch(
        &qpack_payload,
        &low_cfg,
        (&mut qpack_req, &mut target, &mut local_pool),
        (&mut name_scratch, &mut val_scratch),
    )
    .unwrap();
    assert_eq!(
        qpack_req.try_get_header("x-utf").unwrap(),
        VecDeque::from(["é12345678".to_owned()])
    );
    let mut qpack_auth_host: Vec<u8> = vec![0x00, 0x00, 0xD1, 0xD7, 0xC1];
    qpack_auth_host.push(0x50);
    qpack_auth_host.push(15);
    qpack_auth_host.extend_from_slice(b"example.com:443");
    qpack_auth_host.push(0x20 | 4);
    qpack_auth_host.extend_from_slice(b"host");
    qpack_auth_host.push(11);
    qpack_auth_host.extend_from_slice(b"example.com");
    let _: H3DecodedRequestMeta = decode_qpack_request_with_scratch(
        &qpack_auth_host,
        &low_cfg,
        (&mut qpack_req, &mut target, &mut local_pool),
        (&mut name_scratch, &mut val_scratch),
    )
    .unwrap();
    let _: H3DecodedRequestMeta = decode_qpack_request_with_scratch(
        &qpack_payload,
        &low_cfg,
        (&mut qpack_req, &mut target, &mut local_pool),
        (&mut name_scratch, &mut val_scratch),
    )
    .unwrap();
    let mut qpack_len_probes: Vec<u8> = vec![0x00, 0x00, 0xD1, 0xD7, 0xC1];
    qpack_len_probes.push(0x50);
    qpack_len_probes.push(11);
    qpack_len_probes.extend_from_slice(b"example.com");
    for probe in [
        "x2",
        "x444",
        "x66666",
        "x777777",
        "x101010101",
        "x1414141414141",
        "x161616161616161",
        "x1717171717171717",
    ] {
        let pb: &[u8] = probe.as_bytes();
        if pb.len() < 7 {
            qpack_len_probes.push(0x20 | (pb.len() as u8));
        } else {
            qpack_len_probes.push(0x27);
            qpack_len_probes.push((pb.len() - 7) as u8);
        }
        qpack_len_probes.extend_from_slice(pb);
        qpack_len_probes.push(1);
        qpack_len_probes.push(b'1');
    }
    let _: H3DecodedRequestMeta = decode_qpack_request_with_scratch(
        &qpack_len_probes,
        &low_cfg,
        (&mut qpack_req, &mut target, &mut local_pool),
        (&mut name_scratch, &mut val_scratch),
    )
    .unwrap();
    let mut qpack_no_hdrs: Vec<u8> = vec![0x00, 0x00, 0xD1, 0xD7, 0xC1];
    qpack_no_hdrs.push(0x50);
    qpack_no_hdrs.push(11);
    qpack_no_hdrs.extend_from_slice(b"example.com");
    let _: H3DecodedRequestMeta = decode_qpack_request_with_scratch(
        &qpack_no_hdrs,
        &low_cfg,
        (&mut qpack_req, &mut target, &mut local_pool),
        (&mut name_scratch, &mut val_scratch),
    )
    .unwrap();
    assert!(qpack_req.get_headers().is_empty());
    for forbidden in [UPGRADE, KEEP_ALIVE, PROXY_CONNECTION, TRANSFER_ENCODING] {
        let mut bad_qpack: Vec<u8> = vec![0x00, 0x00, 0xD1, 0xD7, 0xC1];
        bad_qpack.push(0x50);
        bad_qpack.push(11);
        bad_qpack.extend_from_slice(b"example.com");
        let fb: &[u8] = forbidden.as_bytes();
        bad_qpack.push(0x27);
        bad_qpack.push((fb.len() - 7) as u8);
        bad_qpack.extend_from_slice(fb);
        bad_qpack.push(1);
        bad_qpack.push(b'1');
        assert!(
            decode_qpack_request_with_scratch(
                &bad_qpack,
                &low_cfg,
                (&mut qpack_req, &mut target, &mut local_pool),
                (&mut name_scratch, &mut val_scratch),
            )
            .is_err()
        );
    }
    let mut slot_ctx: Context = Context::default();
    slot_ctx
        .get_mut_request()
        .get_mut_headers()
        .reserve(MAX_POOLED_PROTOCOL_HEADERS + 4);
    for i in 0..(MAX_PROTOCOL_REUSED_HEADERS + 2) {
        slot_ctx
            .get_mut_request()
            .get_mut_headers()
            .insert(format!("x-s{i}"), VecDeque::from(["v".to_owned()]));
    }
    slot_ctx
        .get_mut_request()
        .get_mut_querys()
        .reserve(MAX_POOLED_PROTOCOL_HEADERS + 4);
    slot_ctx
        .get_mut_request()
        .get_mut_querys()
        .insert("q".to_owned(), VecDeque::from(["1".to_owned()]));
    *slot_ctx.get_mut_request().get_mut_body() = Vec::with_capacity(MAX_POOLED_BUFFER_CAPACITY + 4);
    *slot_ctx.get_mut_request().get_mut_path() =
        String::with_capacity(MAX_POOLED_STRING_CAPACITY + 4);
    *slot_ctx.get_mut_request().get_mut_host() =
        String::with_capacity(MAX_POOLED_STRING_CAPACITY + 4);
    slot_ctx
        .get_mut_response()
        .get_mut_headers()
        .reserve(MAX_POOLED_PROTOCOL_HEADERS + 4);
    *slot_ctx.get_mut_response().get_mut_reason_phrase() =
        String::with_capacity(MAX_POOLED_STRING_CAPACITY + 4);
    *slot_ctx.get_mut_response().get_mut_body() =
        Vec::with_capacity(MAX_POOLED_BUFFER_CAPACITY + 4);
    let _: Option<String> = reset_protocol_slot_context(&mut slot_ctx, &mut local_pool);
    assert_eq!(slot_ctx.get_request().get_headers().capacity(), 0);
    assert_eq!(slot_ctx.get_request().get_querys().capacity(), 0);
    assert_eq!(slot_ctx.get_request().get_body().capacity(), 0);
    assert_eq!(slot_ctx.get_request().get_path().capacity(), 0);
    assert_eq!(slot_ctx.get_request().get_host().capacity(), 0);
    assert_eq!(slot_ctx.get_response().get_headers().capacity(), 0);
    assert_eq!(slot_ctx.get_response().get_reason_phrase().capacity(), 0);
    assert_eq!(slot_ctx.get_response().get_body().capacity(), 0);
    for i in 0..(MAX_PROTOCOL_REUSED_HEADERS + 2) {
        slot_ctx
            .get_mut_request()
            .get_mut_headers()
            .insert(format!("x-t{i}"), VecDeque::from(["v".to_owned()]));
    }
    let _: Option<String> = reset_protocol_slot_context(&mut slot_ctx, &mut local_pool);
    assert!(slot_ctx.get_request().get_headers().is_empty());
    slot_ctx
        .get_mut_request()
        .get_mut_headers()
        .reserve(MAX_POOLED_PROTOCOL_HEADERS + 4);
    let _: Option<String> = reset_protocol_slot_context(&mut slot_ctx, &mut local_pool);
    assert_eq!(slot_ctx.get_request().get_headers().capacity(), 0);
}

#[test]
fn qpack_response_static_table_shortcuts_full_coverage() {
    let head_cases: &[&[u8]] = &[
        b"HTTP/1.1 200 OK\r\ncontent-type: text/css\r\ncache-control: max-age=0\r\nvary: accept-encoding\r\nx-content-type-options: nosniff\r\ncontent-encoding: br\r\netag: \"v1\"\r\naccept-ranges: bytes\r\naccess-control-allow-origin: *\r\nx-frame-options: deny\r\nserver: hyperlane\r\ndate: Mon\r\nlocation: /a\r\nset-cookie: a=1\r\ncontent-length: 0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\ncontent-type: application/javascript\r\ncache-control: no-cache\r\nvary: origin\r\nx-content-type-options: custom\r\ncontent-encoding: gzip\r\naccept-ranges: none\r\naccess-control-allow-origin: https://a.test\r\nx-frame-options: sameorigin\r\n\r\n",
        b"HTTP/1.1 200 OK\r\ncontent-type: image/png\r\ncache-control: no-store\r\nvary: user-agent\r\ncontent-encoding: zstd\r\nx-frame-options: custom\r\n\r\n",
        b"HTTP/1.1 200 OK\r\ncontent-type: image/jpeg\r\ncache-control: public, max-age=31536000\r\n\r\n",
        b"HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\ncache-control: private\r\n\r\n",
        b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 12\r\n\r\n",
        b"HTTP/1.1 200 OK\r\ncontent-type: text/plain;charset=utf-8\r\n\r\n",
        b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\r\n",
        b"HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\nx-four: 1\r\nx-six6: 1\r\nx-eight8: 1\r\nx-ten10101: 1\r\nx-twelve1212: 1\r\nx-thirteen131: 1\r\nx-fourteen1414: 1\r\nx-fifteen151515: 1\r\nx-sixteen1616161: 1\r\nx-twentytwo22222222222: 1\r\nx-twentyseven27272727272727: 1\r\n\r\n",
    ];
    for head in head_cases {
        let mut out: Vec<u8> = Vec::new();
        let meta: H3EncodedResponseMeta = encode_h3_response_head(head, false, &mut out).unwrap();
        assert!(!out.is_empty());
        assert!(!meta.suppress_body);
    }
}

#[test]
fn qpack_static_root_path_and_cached_authority_fast_paths() {
    let cfg: RequestConfig = RequestConfig::default();
    let mut req: Request = Request::default();
    let mut target: String = "/old".to_owned();
    let mut pool: Vec<(String, VecDeque<String>)> = Vec::new();
    let mut hn: Vec<u8> = Vec::new();
    let mut hv: Vec<u8> = Vec::new();
    let mut cached_auth: String = String::new();
    let mut blk_auth_then_root: Vec<u8> = vec![
        0x00, 0x00, 0xD1, 0xD7, 0x50, 0x09, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's', b't',
        0xC1, 0xDD,
    ];
    blk_auth_then_root.extend_from_slice(&[
        0x24, b'h', b'o', b's', b't', 0x09, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's', b't',
    ]);
    assert!(
        decode_qpack_request_cached(
            &blk_auth_then_root,
            &cfg,
            (&mut req, &mut target, &mut pool),
            (&mut hn, &mut hv),
            &mut cached_auth,
        )
        .is_ok()
    );
    assert_eq!(target, "/");
    assert_eq!(cached_auth, "localhost");
    assert!(
        decode_qpack_request_cached(
            &blk_auth_then_root,
            &cfg,
            (&mut req, &mut target, &mut pool),
            (&mut hn, &mut hv),
            &mut cached_auth,
        )
        .is_ok()
    );
    let mut raw_auth: StackBuf<u8, 64> = StackBuf::new();
    assert!(
        decode_qpack_request_cached_raw(
            &blk_auth_then_root,
            &cfg,
            (&mut req, &mut target, &mut pool),
            (&mut hn, &mut hv),
            &mut cached_auth,
            &mut raw_auth,
        )
        .is_ok()
    );
    assert!(
        decode_qpack_request_cached_raw(
            &blk_auth_then_root,
            &cfg,
            (&mut req, &mut target, &mut pool),
            (&mut hn, &mut hv),
            &mut cached_auth,
            &mut raw_auth,
        )
        .is_ok()
    );
    let blk_auth_other: Vec<u8> = vec![
        0x00, 0x00, 0xD1, 0xD7, 0x50, 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0xC1,
    ];
    assert!(
        decode_qpack_request_cached_raw(
            &blk_auth_other,
            &cfg,
            (&mut req, &mut target, &mut pool),
            (&mut hn, &mut hv),
            &mut cached_auth,
            &mut raw_auth,
        )
        .is_ok()
    );
    assert_eq!(cached_auth, "example");
    assert!(
        decode_qpack_request_cached_raw(
            &blk_auth_then_root,
            &cfg,
            (&mut req, &mut target, &mut pool),
            (&mut hn, &mut hv),
            &mut cached_auth,
            &mut raw_auth,
        )
        .is_ok()
    );
    assert_eq!(cached_auth, "localhost");
    let mut blk_host_only_cached: Vec<u8> = vec![0x00, 0x00, 0xD1, 0xD7, 0xC1];
    blk_host_only_cached.extend_from_slice(&[
        0x24, b'h', b'o', b's', b't', 0x09, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's', b't',
    ]);
    assert!(
        decode_qpack_request_cached(
            &blk_host_only_cached,
            &cfg,
            (&mut req, &mut target, &mut pool),
            (&mut hn, &mut hv),
            &mut cached_auth,
        )
        .is_ok()
    );
    let mut blk_lit_auth_cached: Vec<u8> = vec![0x00, 0x00, 0xD1, 0xD7, 0xC1];
    blk_lit_auth_cached.extend_from_slice(&[
        0x27, 0x03, b':', b'a', b'u', b't', b'h', b'o', b'r', b'i', b't', b'y', 0x09, b'l', b'o',
        b'c', b'a', b'l', b'h', b'o', b's', b't',
    ]);
    assert!(
        decode_qpack_request_cached(
            &blk_lit_auth_cached,
            &cfg,
            (&mut req, &mut target, &mut pool),
            (&mut hn, &mut hv),
            &mut cached_auth,
        )
        .is_ok()
    );
    let mut blk_lit_auth_other: Vec<u8> = vec![0x00, 0x00, 0xD1, 0xD7, 0xC1];
    blk_lit_auth_other.extend_from_slice(&[
        0x27, 0x03, b':', b'a', b'u', b't', b'h', b'o', b'r', b'i', b't', b'y', 0x0A, b'o', b't',
        b'h', b'e', b'r', b'.', b't', b'e', b's', b't',
    ]);
    assert!(
        decode_qpack_request_cached(
            &blk_lit_auth_other,
            &cfg,
            (&mut req, &mut target, &mut pool),
            (&mut hn, &mut hv),
            &mut cached_auth,
        )
        .is_ok()
    );
    let blk_missing_auth_and_host: Vec<u8> = vec![0x00, 0x00, 0xD1, 0xD7, 0xC1];
    assert!(
        decode_qpack_request_cached(
            &blk_missing_auth_and_host,
            &cfg,
            (&mut req, &mut target, &mut pool),
            (&mut hn, &mut hv),
            &mut cached_auth,
        )
        .is_err()
    );
    let blk_dup_root_path: Vec<u8> = vec![
        0x00, 0x00, 0xD1, 0xD7, 0x50, 0x09, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's', b't',
        0xC1, 0xC1,
    ];
    assert!(
        decode_qpack_request_cached(
            &blk_dup_root_path,
            &cfg,
            (&mut req, &mut target, &mut pool),
            (&mut hn, &mut hv),
            &mut cached_auth,
        )
        .is_err()
    );
    let blk_root_after_regular: Vec<u8> = vec![
        0x00, 0x00, 0xD1, 0xD7, 0x50, 0x09, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's', b't',
        0xDD, 0xC1,
    ];
    assert!(
        decode_qpack_request_cached(
            &blk_root_after_regular,
            &cfg,
            (&mut req, &mut target, &mut pool),
            (&mut hn, &mut hv),
            &mut cached_auth,
        )
        .is_err()
    );
    let mut blk_host_mismatch: Vec<u8> = vec![
        0x00, 0x00, 0xD1, 0xD7, 0xC1, 0x50, 0x0B, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.',
        b'o', b'r', b'g',
    ];
    blk_host_mismatch.extend_from_slice(&[
        0x24, b'h', b'o', b's', b't', 0x09, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's', b't',
    ]);
    assert!(
        decode_qpack_request_cached(
            &blk_host_mismatch,
            &cfg,
            (&mut req, &mut target, &mut pool),
            (&mut hn, &mut hv),
            &mut cached_auth,
        )
        .is_err()
    );
    let mut blk_long_host: Vec<u8> = vec![
        0x00, 0x00, 0xD1, 0xD7, 0xC1, 0x24, b'h', b'o', b's', b't', 0x7F, 0x03,
    ];
    blk_long_host.extend_from_slice(&[b'a'; 130]);
    assert!(
        decode_qpack_request_cached(
            &blk_long_host,
            &cfg,
            (&mut req, &mut target, &mut pool),
            (&mut hn, &mut hv),
            &mut cached_auth,
        )
        .is_ok()
    );
    let blk_overlong_indexed_and_lit: Vec<u8> = vec![
        0x00, 0x00, 0xD1, 0xD7, 0xC1, 0x50, 0x09, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's',
        b't', 0xFF, 0x89, 0x00, 0x5F, 0x8E, 0x00, 0x03, b'*', b'/', b'*',
    ];
    assert!(
        decode_qpack_request_cached(
            &blk_overlong_indexed_and_lit,
            &cfg,
            (&mut req, &mut target, &mut pool),
            (&mut hn, &mut hv),
            &mut cached_auth,
        )
        .is_ok()
    );
    let blk_trunc_indexed_prefix: Vec<u8> = vec![0x00, 0x00, 0xD1, 0xD7, 0xC1, 0xFF];
    assert!(
        decode_qpack_request_cached(
            &blk_trunc_indexed_prefix,
            &cfg,
            (&mut req, &mut target, &mut pool),
            (&mut hn, &mut hv),
            &mut cached_auth,
        )
        .is_err()
    );
    let blk_trunc_lit_prefix: Vec<u8> = vec![0x00, 0x00, 0xD1, 0xD7, 0xC1, 0x5F];
    assert!(
        decode_qpack_request_cached(
            &blk_trunc_lit_prefix,
            &cfg,
            (&mut req, &mut target, &mut pool),
            (&mut hn, &mut hv),
            &mut cached_auth,
        )
        .is_err()
    );
    let mut huf_cache: H3HuffmanCache = new_h3_huffman_cache();
    let mut last_auth_raw: StackBuf<u8, 64> = StackBuf::new();
    let push_qpack_lit: fn(&mut Vec<u8>, &[u8], bool, &[u8], bool) =
        |out: &mut Vec<u8>, name: &[u8], name_huf: bool, val: &[u8], val_huf: bool| {
            let nbytes: Vec<u8> = if name_huf {
                encode_huffman_bits(name)
            } else {
                name.to_vec()
            };
            let vbytes: Vec<u8> = if val_huf {
                encode_huffman_bits(val)
            } else {
                val.to_vec()
            };
            let nfirst: u8 = if name_huf { 0x28 } else { 0x20 };
            encode_prefix_int(nfirst, 3, nbytes.len() as u64, out);
            out.extend_from_slice(&nbytes);
            let vfirst: u8 = if val_huf { 0x80 } else { 0x00 };
            encode_prefix_int(vfirst, 7, vbytes.len() as u64, out);
            out.extend_from_slice(&vbytes);
        };
    let mut blk_huf_hits: Vec<u8> = vec![
        0x00, 0x00, 0xD1, 0xD7, 0xC1, 0x50, 0x09, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's',
        b't',
    ];
    push_qpack_lit(&mut blk_huf_hits, b"x-cache-hit", true, b"val-hit", true);
    push_qpack_lit(&mut blk_huf_hits, b"x-empty-val", false, b"", true);
    let long_dec_49_val: Vec<u8> = vec![b'0'; 49];
    push_qpack_lit(
        &mut blk_huf_hits,
        b"x-49-val",
        false,
        &long_dec_49_val,
        true,
    );
    let long_dec_49_name: Vec<u8> = vec![b'a'; 49];
    push_qpack_lit(&mut blk_huf_hits, &long_dec_49_name, true, b"ok", false);
    let long_raw_40_val: Vec<u8> = vec![b'z'; 45];
    push_qpack_lit(&mut blk_huf_hits, b"x-raw40", false, &long_raw_40_val, true);
    let long_raw_40_name: Vec<u8> = vec![b'z'; 45];
    push_qpack_lit(&mut blk_huf_hits, &long_raw_40_name, true, b"ok", false);
    let huge_huf_135_val: Vec<u8> = vec![b'z'; 160];
    push_qpack_lit(
        &mut blk_huf_hits,
        b"x-huge-huf",
        false,
        &huge_huf_135_val,
        true,
    );
    for _ in 0..2 {
        assert!(
            decode_qpack_request_cached_full(
                &blk_huf_hits,
                &cfg,
                (&mut req, &mut target, &mut pool),
                (&mut hn, &mut hv),
                &mut cached_auth,
                &mut last_auth_raw,
                &mut huf_cache,
            )
            .is_ok()
        );
    }
    let mut blk_empty_huf_name: Vec<u8> = vec![0x00, 0x00, 0xD1, 0xD7, 0xC1];
    push_qpack_lit(&mut blk_empty_huf_name, b"", true, b"v", false);
    assert!(
        decode_qpack_request_cached_full(
            &blk_empty_huf_name,
            &cfg,
            (&mut req, &mut target, &mut pool),
            (&mut hn, &mut hv),
            &mut cached_auth,
            &mut last_auth_raw,
            &mut huf_cache,
        )
        .is_err()
    );
    let mut blk_huf_pseudo_short: Vec<u8> = vec![0x00, 0x00, 0xD1, 0xD7, 0xC1];
    push_qpack_lit(&mut blk_huf_pseudo_short, b":x", true, b"v", false);
    assert!(
        decode_qpack_request_cached_full(
            &blk_huf_pseudo_short,
            &cfg,
            (&mut req, &mut target, &mut pool),
            (&mut hn, &mut hv),
            &mut cached_auth,
            &mut last_auth_raw,
            &mut huf_cache,
        )
        .is_err()
    );
    let mut blk_huf_pseudo_long: Vec<u8> = vec![0x00, 0x00, 0xD1, 0xD7, 0xC1];
    let mut long_pseudo_name: Vec<u8> = vec![b':'];
    long_pseudo_name.extend_from_slice(&[b'z'; 45]);
    push_qpack_lit(
        &mut blk_huf_pseudo_long,
        &long_pseudo_name,
        true,
        b"v",
        false,
    );
    assert!(
        decode_qpack_request_cached_full(
            &blk_huf_pseudo_long,
            &cfg,
            (&mut req, &mut target, &mut pool),
            (&mut hn, &mut hv),
            &mut cached_auth,
            &mut last_auth_raw,
            &mut huf_cache,
        )
        .is_err()
    );
    let mut blk_plain_pseudo: Vec<u8> = vec![0x00, 0x00, 0xD1, 0xD7, 0xC1];
    push_qpack_lit(&mut blk_plain_pseudo, b":x", false, b"v", false);
    assert!(
        decode_qpack_request_cached_full(
            &blk_plain_pseudo,
            &cfg,
            (&mut req, &mut target, &mut pool),
            (&mut hn, &mut hv),
            &mut cached_auth,
            &mut last_auth_raw,
            &mut huf_cache,
        )
        .is_err()
    );
    let mut blk_huf_name_collision: Vec<u8> = vec![
        0x00, 0x00, 0xD1, 0xD7, 0xC1, 0x50, 0x09, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's',
        b't',
    ];
    push_qpack_lit(&mut blk_huf_name_collision, b"val-hit", true, b"x", false);
    for idx in 0..20u8 {
        let same_len_name: [u8; 5] = [b'x', b'-', b'0', b'0' + (idx / 10), b'0' + (idx % 10)];
        push_qpack_lit(
            &mut blk_huf_name_collision,
            &same_len_name,
            true,
            b"1",
            false,
        );
    }
    for idx in 0..20u8 {
        let diff_len_name: String =
            format!("x-diff-{idx}-{}", "0".repeat(usize::from(idx % 5) + 1));
        push_qpack_lit(
            &mut blk_huf_name_collision,
            diff_len_name.as_bytes(),
            true,
            b"1",
            false,
        );
    }
    assert!(
        decode_qpack_request_cached_full(
            &blk_huf_name_collision,
            &cfg,
            (&mut req, &mut target, &mut pool),
            (&mut hn, &mut hv),
            &mut cached_auth,
            &mut last_auth_raw,
            &mut huf_cache,
        )
        .is_ok()
    );
}

#[test]
fn split_validated_protocol_target_covers_multi_query_and_fragment() {
    assert_eq!(
        split_validated_protocol_target("/a?b=1?c=2"),
        Some(("/a", "b=1?c=2"))
    );
    assert_eq!(split_validated_protocol_target("/a?b=1#frag"), None);
    assert_eq!(
        split_validated_protocol_target("/plain"),
        Some(("/plain", EMPTY_STR))
    );
}
