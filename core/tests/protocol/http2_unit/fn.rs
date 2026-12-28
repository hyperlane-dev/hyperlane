use super::*;

fn dummy_peers() -> StreamPeers {
    StreamPeers {
        local: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8443),
        remote: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50000),
    }
}

fn build_h2_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len: usize = payload.len();
    let mut out: Vec<u8> = Vec::with_capacity(9 + len);
    out.push(((len >> 16) & 0xFF) as u8);
    out.push(((len >> 8) & 0xFF) as u8);
    out.push((len & 0xFF) as u8);
    out.push(frame_type);
    out.push(flags);
    out.extend_from_slice(&(stream_id & 0x7FFF_FFFF).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn encode_hpack_lit_raw(out: &mut Vec<u8>, name: &str, value: &str, indexed: bool) {
    out.push(if indexed { 0x40 } else { 0x00 });
    encode_prefix_int(0x00, 7, name.len() as u64, out);
    out.extend_from_slice(name.as_bytes());
    encode_prefix_int(0x00, 7, value.len() as u64, out);
    out.extend_from_slice(value.as_bytes());
}

fn encode_hpack_huff_bytes(out: &mut Vec<u8>, data: &[u8]) {
    encode_prefix_int(0x80, 7, data.len() as u64, out);
    out.extend_from_slice(data);
}

fn build_env(server: Server, cfg: RequestConfig) -> ConnectionEnv {
    let pipeline: CompiledPipeline = CompiledPipeline::from_server(&server);
    ConnectionEnv {
        shared: Arc::new(ConnectionShared {
            server,
            pipeline,
            request_config: cfg,
            protocol: ServerProtocol::Http2,
            tls_config: None,
        }),
    }
}

async fn run_raw_h2_session(server: Server, cfg: RequestConfig, wire: Vec<u8>) -> Vec<u8> {
    let (mut client_io, server_io): (DuplexStream, DuplexStream) = duplex(512 * 1024);
    let (_sh_tx, sh_rx): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    let env: ConnectionEnv = build_env(server, cfg);
    let srv_task: JoinHandle<()> = spawn(async move {
        let conn: Result<H2Connection<DuplexStream>, String> = handshake_h2(server_io, &cfg).await;
        serve_h2_connection(env, dummy_peers(), conn, sh_rx).await;
    });
    let _: Result<(), io::Error> = client_io.write_all(&wire).await;
    let _: Result<(), io::Error> = client_io.shutdown().await;
    let mut response_bytes: Vec<u8> = Vec::new();
    let _: Result<usize, io::Error> = client_io.read_to_end(&mut response_bytes).await;
    let _: bool = srv_task.await.is_ok();
    response_bytes
}

async fn make_h2_client_server(
    server: Server,
    initial_window: u32,
) -> (H2TestClientPair, JoinHandle<()>, watch::Sender<()>) {
    let (client_io, server_io): (DuplexStream, DuplexStream) = duplex(512 * 1024);
    let (sh_tx, sh_rx): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    let cfg: RequestConfig = RequestConfig::default();
    let env: ConnectionEnv = build_env(server, cfg);
    let srv_task: JoinHandle<()> = spawn(async move {
        let conn: Result<H2Connection<DuplexStream>, String> = handshake_h2(server_io, &cfg).await;
        serve_h2_connection(env, dummy_peers(), conn, sh_rx).await;
    });
    let mut cl_builder: client::Builder = client::Builder::new();
    cl_builder
        .initial_window_size(initial_window)
        .initial_connection_window_size(initial_window.max(65_535));
    let (send_req, cl_conn): (SendRequest<Bytes>, client::Connection<DuplexStream, Bytes>) =
        cl_builder.handshake(client_io).await.unwrap();
    let cl_driver: JoinHandle<()> = spawn(async move {
        let _: Result<(), h2::Error> = cl_conn.await;
    });
    ((send_req, cl_driver), srv_task, sh_tx)
}

#[test]
fn hpack_dynamic_table_and_request_codec_full_coverage() {
    let mut tbl: HpackDynamicTable = HpackDynamicTable::new(4096);
    assert_eq!(tbl.len(), 0);
    assert_eq!(tbl.byte_size(), 0);
    assert!(tbl.get(0).is_none());
    assert_eq!(tbl.get(2), Some((":method", "GET")));
    assert!(tbl.get(62).is_none());
    for i in 0..80usize {
        tbl.insert(&format!("x-k{i}"), &format!("v{i}"));
    }
    assert!(tbl.len() > 66);
    assert!(tbl.get(128).is_some());
    assert!(!tbl.update_max_size(8192));
    assert!(tbl.update_max_size(64));
    assert!(tbl.byte_size() <= 64);
    assert!(tbl.update_max_size(4096));
    let huge_key: String = "k".repeat(MAX_POOLED_STRING_CAPACITY + 16);
    let huge_val: String = "v".repeat(MAX_POOLED_STRING_CAPACITY + 16);
    let mut tbl_huge: HpackDynamicTable = HpackDynamicTable::new(MAX_POOLED_STRING_CAPACITY * 4);
    tbl_huge.insert(&huge_key, "1");
    tbl_huge.insert("k", &huge_val);
    assert!(tbl_huge.update_max_size(0));
    assert_eq!(tbl_huge.len(), 0);
    assert_eq!(tbl_huge.byte_size(), 0);
    assert!(tbl.update_max_size(4096));
    for i in 0..(HPACK_FREE_POOL_CAP + 4) {
        tbl.insert(&format!("x-f{i}"), "val");
    }
    assert!(tbl.update_max_size(0));
    assert!(tbl.update_max_size(4096));
    let mut tbl_small: HpackDynamicTable = HpackDynamicTable::new(64);
    tbl_small.insert("x-huge", &"v".repeat(100));
    assert_eq!(tbl_small.len(), 0);
    let mut req: Request = Request::default();
    let mut target: String = String::new();
    let mut pool: Vec<(String, VecDeque<String>)> = Vec::new();
    let mut last_auth: String = String::new();
    let cfg: RequestConfig = RequestConfig::default();
    let mut tbl_idx: HpackDynamicTable = HpackDynamicTable::new(8192);
    for i in 0..70usize {
        tbl_idx.insert(&format!("x-d{i}"), &format!("v{i}"));
    }
    let mut idx127_block: Vec<u8> = vec![0x3F, 0xE1, 0x1F, 0x82, 0x86, 0x84, 0x41];
    encode_prefix_int(0x00, 7, 9, &mut idx127_block);
    idx127_block.extend_from_slice(b"localhost");
    idx127_block.extend_from_slice(&[0xFF, 0x01]);
    idx127_block.push(0x0F);
    idx127_block.push(0x30);
    encode_prefix_int(0x00, 7, 3, &mut idx127_block);
    idx127_block.extend_from_slice(b"val");
    idx127_block.push(0x00);
    encode_hpack_huff_bytes(
        &mut idx127_block,
        &[
            0xF1, 0xE3, 0xC2, 0xE5, 0xF2, 0x3A, 0x6B, 0xA0, 0xAB, 0x90, 0xF4, 0xFF,
        ],
    );
    encode_hpack_huff_bytes(
        &mut idx127_block,
        &[
            0xF1, 0xE3, 0xC2, 0xE5, 0xF2, 0x3A, 0x6B, 0xA0, 0xAB, 0x90, 0xF4, 0xFF,
        ],
    );
    req.get_mut_querys()
        .insert("q".to_owned(), VecDeque::from(vec!["1".to_owned()]));
    req.set_body(b"stale-body".to_vec());
    let meta1: H2DecodedRequestMeta = decode_hpack_request(
        &idx127_block,
        &cfg,
        65_536,
        &mut tbl_idx,
        (&mut req, &mut target, &mut pool),
        &mut last_auth,
    )
    .unwrap();
    assert!(!meta1.is_head);
    assert!(req.get_body().is_empty());
    assert!(req.get_querys().is_empty());
    let comp_err_blocks: Vec<Vec<u8>> = vec![
        vec![0x80],
        vec![0xFF, 0x80],
        vec![0x82, 0x20],
        vec![0x3F, 0xFF, 0x7F],
        vec![0x3F, 0x80],
        vec![0x7F, 0x80],
        vec![0x40],
        vec![0x40, 0x7F, 0x80],
        vec![0x40, 0x05, b'a'],
        vec![0x40, 0x81, 0x00],
        vec![0x0F, 0xFF, 0x01, 0x01, b'v'],
        vec![0x41],
        vec![0x41, 0x81, 0x00],
        vec![0x41, 0x05, b'a'],
        vec![0x7F],
        vec![0x0F],
    ];
    for bad in comp_err_blocks {
        let mut t: HpackDynamicTable = HpackDynamicTable::new(4096);
        assert!(matches!(
            decode_hpack_request(
                &bad,
                &cfg,
                4096,
                &mut t,
                (&mut req, &mut target, &mut pool),
                &mut last_auth
            ),
            Err(HpackDecodeError::Compression)
        ));
    }
    let mut t_trail: HpackDynamicTable = HpackDynamicTable::new(4096);
    let mut tr_ok: Vec<u8> = vec![0x20, 0x3F, 0xE1, 0x1F];
    encode_hpack_lit_raw(&mut tr_ok, "grpc-status", "0", true);
    assert!(decode_hpack_trailers(&tr_ok, &mut t_trail).is_ok());
    let mut tr_pseudo: Vec<u8> = vec![0x88];
    assert!(matches!(
        decode_hpack_trailers(&tr_pseudo, &mut t_trail),
        Err(HpackDecodeError::Request(_))
    ));
    tr_pseudo.clear();
    encode_hpack_lit_raw(&mut tr_pseudo, "BAD-UPPER", "v", false);
    assert!(matches!(
        decode_hpack_trailers(&tr_pseudo, &mut t_trail),
        Err(HpackDecodeError::Request(_))
    ));
    assert!(matches!(
        decode_hpack_trailers(&[0x80], &mut t_trail),
        Err(HpackDecodeError::Compression)
    ));
    let mut t_req: HpackDynamicTable = HpackDynamicTable::new(4096);
    for method_str in [
        "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "TRACE", "PURGE",
    ] {
        let mut b: Vec<u8> = Vec::new();
        encode_hpack_lit_raw(&mut b, ":method", method_str, false);
        encode_hpack_lit_raw(&mut b, ":scheme", "https", false);
        if method_str == "OPTIONS" {
            encode_hpack_lit_raw(&mut b, ":path", "*", false);
        } else {
            encode_hpack_lit_raw(&mut b, ":path", "/p?a=1", false);
        }
        encode_hpack_lit_raw(&mut b, ":authority", "localhost:443", false);
        encode_hpack_lit_raw(&mut b, "host", "localhost", false);
        let m: H2DecodedRequestMeta = decode_hpack_request(
            &b,
            &cfg,
            4096,
            &mut t_req,
            (&mut req, &mut target, &mut pool),
            &mut last_auth,
        )
        .unwrap();
        assert_eq!(m.is_head, method_str == "HEAD");
    }
    let mut b_post_fast: Vec<u8> = vec![0x83, 0x87, 0x84];
    encode_hpack_lit_raw(&mut b_post_fast, "te", "trailers", false);
    encode_hpack_lit_raw(&mut b_post_fast, "expect", "other, 100-continue", false);
    encode_hpack_lit_raw(&mut b_post_fast, "content-length", "5", false);
    let m_post: H2DecodedRequestMeta = decode_hpack_request(
        &b_post_fast,
        &cfg,
        4096,
        &mut t_req,
        (&mut req, &mut target, &mut pool),
        &mut last_auth,
    )
    .unwrap();
    assert_eq!(m_post.declared_content_length, Some(5));
    assert!(m_post.expect_continue);
    let mut b_post_zero: Vec<u8> = vec![0x83, 0x86];
    encode_hpack_lit_raw(&mut b_post_zero, ":path", "/no-root", false);
    encode_hpack_lit_raw(&mut b_post_zero, "expect", "100-continue", false);
    encode_hpack_lit_raw(&mut b_post_zero, "content-length", "0", false);
    let m_zero: H2DecodedRequestMeta = decode_hpack_request(
        &b_post_zero,
        &cfg,
        4096,
        &mut t_req,
        (&mut req, &mut target, &mut pool),
        &mut last_auth,
    )
    .unwrap();
    assert!(!m_zero.expect_continue);
    let mut b_connect: Vec<u8> = Vec::new();
    encode_hpack_lit_raw(&mut b_connect, ":method", "CONNECT", false);
    encode_hpack_lit_raw(&mut b_connect, ":authority", "example.com:443", false);
    assert!(
        decode_hpack_request(
            &b_connect,
            &cfg,
            4096,
            &mut t_req,
            (&mut req, &mut target, &mut pool),
            &mut last_auth
        )
        .is_ok()
    );
    let mut b_custom_scheme: Vec<u8> = Vec::new();
    encode_hpack_lit_raw(&mut b_custom_scheme, ":method", "GET", false);
    encode_hpack_lit_raw(&mut b_custom_scheme, ":scheme", "coap+tcp", false);
    encode_hpack_lit_raw(&mut b_custom_scheme, ":path", "/", false);
    let long_host: String = format!("{}.example.com", "a".repeat(130));
    encode_hpack_lit_raw(&mut b_custom_scheme, ":authority", &long_host, false);
    encode_hpack_lit_raw(&mut b_custom_scheme, "host", &long_host, false);
    assert!(
        decode_hpack_request(
            &b_custom_scheme,
            &cfg,
            4096,
            &mut t_req,
            (&mut req, &mut target, &mut pool),
            &mut last_auth
        )
        .is_ok()
    );
    let mut b_long_scheme: Vec<u8> = Vec::new();
    let long_scheme: String = "a".repeat(65);
    encode_hpack_lit_raw(&mut b_long_scheme, ":method", "GET", false);
    encode_hpack_lit_raw(&mut b_long_scheme, ":scheme", &long_scheme, false);
    encode_hpack_lit_raw(&mut b_long_scheme, ":path", "/", false);
    encode_hpack_lit_raw(&mut b_long_scheme, ":authority", "example.com", false);
    assert!(matches!(
        decode_hpack_request(
            &b_long_scheme,
            &cfg,
            4096,
            &mut t_req,
            (&mut req, &mut target, &mut pool),
            &mut last_auth
        ),
        Err(HpackDecodeError::Request(_))
    ));
    let mut b_host_only: Vec<u8> = vec![0x82, 0x87, 0x84];
    encode_hpack_lit_raw(&mut b_host_only, "host", "only.example.com", false);
    encode_hpack_lit_raw(&mut b_host_only, "expect", "not-continue", false);
    assert!(
        decode_hpack_request(
            &b_host_only,
            &cfg,
            4096,
            &mut t_req,
            (&mut req, &mut target, &mut pool),
            &mut last_auth
        )
        .is_ok()
    );
    assert_eq!(req.get_host(), "only.example.com");
    let mut b_non_utf8_pseudo: Vec<u8> = vec![0x40, 0x02, b':', 0xFF, 0x01, b'v'];
    b_non_utf8_pseudo.push(0x82);
    assert!(matches!(
        decode_hpack_request(
            &b_non_utf8_pseudo,
            &cfg,
            4096,
            &mut t_req,
            (&mut req, &mut target, &mut pool),
            &mut last_auth
        ),
        Err(HpackDecodeError::Request(_))
    ));
    let bad_requests: Vec<Vec<(&str, &str)>> = vec![
        vec![("BAD", "1"), ("BAD2", "2"), (":method", "GET")],
        vec![("x-k", "\x01"), ("x-after", "1")],
        vec![(":method", "GET"), ("x-a", "1"), (":path", "/")],
        vec![
            (":method", "GET"),
            (":method", "POST"),
            (":scheme", "http"),
            (":path", "/"),
        ],
        vec![(":method", ""), (":scheme", "http"), (":path", "/")],
        vec![(":method", "GE T"), (":scheme", "http"), (":path", "/")],
        vec![
            (":method", "GET"),
            (":scheme", "http"),
            (":scheme", "https"),
            (":path", "/"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "coap"),
            (":scheme", "ftp"),
            (":path", "/"),
        ],
        vec![(":method", "GET"), (":scheme", "coap")],
        vec![(":method", "GET"), (":scheme", ""), (":path", "/")],
        vec![(":method", "GET"), (":scheme", "1bad"), (":path", "/")],
        vec![(":method", "GET"), (":scheme", "ht tp"), (":path", "/")],
        vec![
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":path", "/b"),
        ],
        vec![(":method", "GET"), (":scheme", "http"), (":path", "")],
        vec![(":method", "GET"), (":scheme", "http"), (":path", "*")],
        vec![
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "relative"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/a#frag"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "a"),
            (":authority", "b"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            ("x-foo", "1"),
            (":authority", "a"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":status", "200"),
        ],
        vec![(":scheme", "http"), (":path", "/")],
        vec![(":method", "GET"), (":path", "/")],
        vec![(":method", "GET"), (":scheme", "http")],
        vec![
            (":method", "CONNECT"),
            (":path", "/"),
            (":authority", "a:443"),
        ],
        vec![
            (":method", "CONNECT"),
            (":scheme", "https"),
            (":authority", "a:443"),
        ],
        vec![(":method", "CONNECT")],
        vec![
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            ("connection", "close"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            ("te", "gzip"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            ("host", "a"),
            ("host", "b"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            ("content-length", "1"),
            ("content-length", "1"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            ("content-length", "abc"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "bad@host"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            ("host", "bad@host"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "a.com"),
            ("host", "b.com"),
        ],
    ];
    for pairs in bad_requests {
        let mut blk: Vec<u8> = Vec::new();
        for (k, v) in pairs {
            encode_hpack_lit_raw(&mut blk, k, v, false);
        }
        assert!(matches!(
            decode_hpack_request(
                &blk,
                &cfg,
                4096,
                &mut t_req,
                (&mut req, &mut target, &mut pool),
                &mut last_auth
            ),
            Err(HpackDecodeError::Request(_))
        ));
    }
    let mut tight: RequestConfig = RequestConfig::default();
    tight
        .set_max_header_count(1)
        .set_max_header_key_size(4)
        .set_max_header_value_size(4)
        .set_max_path_size(4)
        .set_max_body_size(4);
    let mut blk_list_big: Vec<u8> = vec![0x82, 0x87, 0x84];
    encode_hpack_lit_raw(&mut blk_list_big, "x-a", "123456", false);
    encode_hpack_lit_raw(&mut blk_list_big, "x-b", "123456", false);
    assert!(matches!(
        decode_hpack_request(
            &blk_list_big,
            &cfg,
            60,
            &mut t_req,
            (&mut req, &mut target, &mut pool),
            &mut last_auth
        ),
        Err(HpackDecodeError::Request(RequestError::TooManyHeaders(_)))
    ));
    let mut blk_too_many: Vec<u8> = vec![0x82, 0x87, 0x84];
    encode_hpack_lit_raw(&mut blk_too_many, "a", "1", false);
    encode_hpack_lit_raw(&mut blk_too_many, "b", "2", false);
    assert!(matches!(
        decode_hpack_request(
            &blk_too_many,
            &tight,
            4096,
            &mut t_req,
            (&mut req, &mut target, &mut pool),
            &mut last_auth
        ),
        Err(HpackDecodeError::Request(RequestError::TooManyHeaders(_)))
    ));
    let mut blk_long_key: Vec<u8> = vec![0x82, 0x87, 0x84];
    encode_hpack_lit_raw(&mut blk_long_key, "x-long", "1", false);
    assert!(matches!(
        decode_hpack_request(
            &blk_long_key,
            &tight,
            4096,
            &mut t_req,
            (&mut req, &mut target, &mut pool),
            &mut last_auth
        ),
        Err(HpackDecodeError::Request(RequestError::HeaderKeyTooLong(_)))
    ));
    let mut blk_long_val: Vec<u8> = vec![0x82, 0x87, 0x84];
    encode_hpack_lit_raw(&mut blk_long_val, "x", "12345", false);
    assert!(matches!(
        decode_hpack_request(
            &blk_long_val,
            &tight,
            4096,
            &mut t_req,
            (&mut req, &mut target, &mut pool),
            &mut last_auth
        ),
        Err(HpackDecodeError::Request(RequestError::HeaderValueTooLong(
            _
        )))
    ));
    let blk_huf_name_bad_val: Vec<u8> = vec![
        0x82, 0x87, 0x84, 0x00, 0x86, 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf, 0x05, b'a',
    ];
    assert!(matches!(
        decode_hpack_request(
            &blk_huf_name_bad_val,
            &cfg,
            4096,
            &mut t_req,
            (&mut req, &mut target, &mut pool),
            &mut last_auth
        ),
        Err(HpackDecodeError::Compression)
    ));
    let mut blk_big_cl: Vec<u8> = vec![0x82, 0x87, 0x84];
    encode_hpack_lit_raw(&mut blk_big_cl, "content-length", "10", false);
    let mut tight_cl: RequestConfig = RequestConfig::default();
    tight_cl.set_max_body_size(4);
    assert!(matches!(
        decode_hpack_request(
            &blk_big_cl,
            &tight_cl,
            4096,
            &mut t_req,
            (&mut req, &mut target, &mut pool),
            &mut last_auth
        ),
        Err(HpackDecodeError::Request(
            RequestError::ContentLengthTooLarge(_)
        ))
    ));
    let mut blk_long_path: Vec<u8> = vec![0x82, 0x87];
    encode_hpack_lit_raw(&mut blk_long_path, ":path", "/too-long", false);
    assert!(matches!(
        decode_hpack_request(
            &blk_long_path,
            &tight,
            4096,
            &mut t_req,
            (&mut req, &mut target, &mut pool),
            &mut last_auth
        ),
        Err(HpackDecodeError::Request(RequestError::PathTooLong(_)))
    ));
    let mut blk_low_cl: Vec<u8> = vec![0x82, 0x87, 0x84];
    encode_hpack_lit_raw(&mut blk_low_cl, "content-length", "5", false);
    assert!(
        decode_hpack_request(
            &blk_low_cl,
            &RequestConfig::low_security(),
            4096,
            &mut t_req,
            (&mut req, &mut target, &mut pool),
            &mut last_auth
        )
        .is_ok()
    );
    let mut blk_1byte: Vec<u8> = vec![0x82];
    assert!(matches!(
        decode_hpack_request(
            &blk_1byte,
            &cfg,
            4096,
            &mut t_req,
            (&mut req, &mut target, &mut pool),
            &mut last_auth
        ),
        Err(HpackDecodeError::Request(_))
    ));
    blk_1byte.push(0x88);
    assert!(matches!(
        decode_hpack_request(
            &blk_1byte,
            &cfg,
            4096,
            &mut t_req,
            (&mut req, &mut target, &mut pool),
            &mut last_auth
        ),
        Err(HpackDecodeError::Request(_))
    ));
}

#[test]
fn hpack_response_encoder_full_coverage() {
    let mut out: Vec<u8> = Vec::new();
    for code in [200usize, 204, 206, 304, 400, 404, 500, 201, 418] {
        out.clear();
        encode_hpack_status(code, &mut out);
        assert!(!out.is_empty());
    }
    for name in [
        "age",
        "x-3",
        "date",
        "etag",
        "link",
        "vary",
        "x-04",
        "allow",
        "x-005",
        "server",
        "x-0006",
        "expires",
        "x-00007",
        "location",
        "x-000008",
        "set-cookie",
        "x-00000010",
        "retry-after",
        "x-000000011",
        "content-type",
        "x-0000000012",
        "cache-control",
        "accept-ranges",
        "content-range",
        "last-modified",
        "x-00000000013",
        "content-length",
        "x-000000000014",
        "content-encoding",
        "content-language",
        "content-location",
        "www-authenticate",
        "x-00000000000016",
        "content-disposition",
        "x-00000000000000019",
        "strict-transport-security",
        "x-00000000000000000000025",
        "access-control-allow-origin",
        "x-0000000000000000000000027",
        "x-custom",
    ] {
        out.clear();
        encode_hpack_header(name.as_bytes(), b"val", &mut out);
        assert!(!out.is_empty());
    }
    let mut stack: [MaybeUninit<u8>; 80] = [const { MaybeUninit::uninit() }; 80];
    let h2_wire: Vec<u8> = [
        FAST_PROTOCOL_H2_200_PREFIX,
        b"5",
        FAST_PROTOCOL_DEFAULT_SUFFIX,
        b"hello",
    ]
    .concat();
    assert!(try_encode_fast_h2_200_wire_stack(&h2_wire, false, &mut stack).is_some());
    assert!(try_encode_fast_h2_200_wire_stack(&h2_wire, true, &mut stack).is_some());
    let h11_wire: Vec<u8> = [
        FAST_PROTOCOL_H11_200_PREFIX,
        b"2",
        FAST_PROTOCOL_DEFAULT_SUFFIX,
        b"ok",
    ]
    .concat();
    assert!(try_encode_fast_h2_200_wire_stack(&h11_wire, false, &mut stack).is_some());
    let grpc_wire: Vec<u8> = [
        FAST_PROTOCOL_H2_GRPC_PREFIX,
        b"0",
        FAST_PROTOCOL_GRPC_SUFFIX,
    ]
    .concat();
    assert!(try_encode_fast_h2_200_wire_stack(&grpc_wire, false, &mut stack).is_some());
    assert!(
        try_encode_fast_h2_200_wire_stack(b"HTTP/1.1 404 Not Found\r\n\r\n", false, &mut stack)
            .is_none()
    );
    assert!(
        try_encode_fast_h2_200_wire_stack(
            &[FAST_PROTOCOL_H2_200_PREFIX, b"x"].concat(),
            false,
            &mut stack
        )
        .is_none()
    );
    assert!(
        try_encode_fast_h2_200_wire_stack(
            &[FAST_PROTOCOL_H2_200_PREFIX, b"99999999999999999999999"].concat(),
            false,
            &mut stack
        )
        .is_none()
    );
    assert!(
        try_encode_fast_h2_200_wire_stack(
            &[FAST_PROTOCOL_H2_200_PREFIX, b"123"].concat(),
            false,
            &mut stack
        )
        .is_none()
    );
    assert!(
        try_encode_fast_h2_200_wire_stack(
            &[FAST_PROTOCOL_H2_200_PREFIX, b"5", b"\r\n"].concat(),
            false,
            &mut stack
        )
        .is_none()
    );
    let mut bad_st: Response = Response::default();
    bad_st.set_status_code(99);
    assert!(
        encode_hpack_response_direct(&bad_st, false, false, &mut out)
            .unwrap()
            .is_err()
    );
    for (code, is_head_call, req_is_head, body_len) in [
        (200usize, false, false, 2usize),
        (200, false, true, 2),
        (200, true, false, 0),
        (200, true, false, 4),
        (100, false, false, 0),
        (204, false, false, 0),
        (205, false, false, 0),
        (304, false, false, 0),
    ] {
        let mut r: Response = Response::default();
        r.set_status_code(code).set_body(vec![b'a'; body_len]);
        out.clear();
        assert!(
            encode_hpack_response_direct(&r, is_head_call, req_is_head, &mut out)
                .unwrap()
                .is_ok()
        );
    }
    let mut r_nom: Response = Response::default();
    r_nom.set_header(CONNECTION, "keep-alive, close, , x-nom");
    assert!(encode_hpack_response_direct(&r_nom, false, false, &mut out).is_none());
    let mut r_ce: Response = Response::default();
    r_ce.set_header(CONTENT_ENCODING, "gzip");
    assert!(encode_hpack_response_direct(&r_ce, false, false, &mut out).is_none());
    let mut r_te: Response = Response::default();
    r_te.set_header(TRANSFER_ENCODING, "chunked");
    assert!(encode_hpack_response_direct(&r_te, false, false, &mut out).is_none());
    let long_upper: String = format!("X-{}", "A".repeat(70));
    let mut r_rich: Response = Response::default();
    {
        let hdrs: &mut ResponseHeaders = r_rich.get_mut_headers();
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
        hdrs.insert(
            KEEP_ALIVE.to_owned(),
            VecDeque::from(vec!["timeout=5".to_owned()]),
        );
        hdrs.insert("bad name".to_owned(), VecDeque::from(vec!["1".to_owned()]));
        hdrs.insert(
            CONTENT_LENGTH.to_owned(),
            VecDeque::from(vec!["5".to_owned()]),
        );
        hdrs.insert(
            "x-len-ten0".to_owned(),
            VecDeque::from(vec!["1".to_owned()]),
        );
        hdrs.insert(
            "x-len-sixteen-16".to_owned(),
            VecDeque::from(vec!["1".to_owned()]),
        );
        hdrs.insert(
            "x-len-seventeen-7".to_owned(),
            VecDeque::from(vec!["1".to_owned()]),
        );
        hdrs.insert(
            "x-len-fourteen".to_owned(),
            VecDeque::from(vec!["1".to_owned()]),
        );
        hdrs.insert(
            "x-len-twelve".to_owned(),
            VecDeque::from(vec!["1".to_owned()]),
        );
        hdrs.insert(
            "x-low".to_owned(),
            VecDeque::from(vec!["ok".to_owned(), "\x01bad".to_owned()]),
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
    r_rich.set_body(b"hello".as_slice());
    out.clear();
    assert!(
        encode_hpack_response_direct(&r_rich, false, false, &mut out)
            .unwrap()
            .is_ok()
    );
    let mut r_sse: Response = Response::default();
    r_sse.set_header(CONTENT_TYPE, "text/event-stream; charset=utf-8");
    out.clear();
    let sse_meta: H2EncodedResponseMeta =
        encode_hpack_response_direct(&r_sse, false, false, &mut out)
            .unwrap()
            .unwrap();
    assert_eq!(sse_meta.announced_len, None);
    for bad_head in [
        &b"\xff\r\n\r\n"[..],
        &b""[..],
        &b"NOPE 200 OK\r\n\r\n"[..],
        &b"HTTP/1.1\r\n\r\n"[..],
        &b"HTTP/1.1 abc\r\n\r\n"[..],
        &b"HTTP/1.1 99 Bad\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nNoColon\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nbad name: v\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nx-k: \x01\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n"[..],
    ] {
        out.clear();
        assert!(encode_hpack_response_head(bad_head, false, &mut out).is_err());
    }
    let mut big_head: String = String::from(
        "HTTP/1.1 200 OK\r\nConnection: , keep-alive, close, n1, n2, n3, n4, n5, n6, n7, n8, n9\r\nKeep-Alive: 5\r\nn1: drop\r\nn9: drop\r\nContent-Length: 5\r\nContent-Length: 5\r\nx-low: v\r\n",
    );
    big_head.push_str(&format!("{long_upper}: v\r\n"));
    for i in 0..34usize {
        big_head.push_str(&format!("X-H{i}: v{i}\r\n"));
    }
    big_head.push_str("\r\n");
    out.clear();
    assert!(encode_hpack_response_head(big_head.as_bytes(), false, &mut out).is_ok());
    out.clear();
    assert!(
        encode_hpack_response_head(
            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
            false,
            &mut out
        )
        .is_ok()
    );
    out.clear();
    assert!(
        encode_hpack_response_head(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
            true,
            &mut out
        )
        .unwrap()
        .suppress_body
    );
}

#[tokio::test]
async fn h2_shared_and_direct_transport_full_coverage() {
    let waker: &'static Waker = Waker::noop();
    let mut cx: task::Context<'_> = task::Context::from_waker(waker);
    let peers: StreamPeers = dummy_peers();
    let peers_alt: StreamPeers = StreamPeers {
        local: peers.local,
        remote: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50001),
    };
    let conn_arc: Arc<H2ConnCell> = Arc::new(H2ConnCell::new(H2ConnShared::new(65_536)));
    let conn_arc2: Arc<H2ConnCell> = Arc::new(H2ConnCell::new(H2ConnShared::new(65_536)));
    {
        let mut g: H2ConnLockGuard<'_> = conn_arc.lock();
        g.write_ping_ack(&[1, 2, 3, 4, 5, 6, 7, 8]);
        g.peer_max_frame_size = 4;
        g.write_headers_block(1, b"0123456789ab", true);
        g.peer_max_frame_size = H2_MIN_MAX_FRAME_SIZE;
        g.return_body_buf(Vec::new());
        g.return_body_buf(Vec::with_capacity(MAX_POOLED_BUFFER_CAPACITY + 16));
        for _ in 0..(H2_CONN_BODY_POOL_CAP + 2) {
            g.return_body_buf(Vec::with_capacity(64));
        }
        let _: Vec<u8> = g.take_body_buf();
        g.remove_send_stream(999);
        g.remove_recv_stream(999);
        g.register_send_stream(1);
        g.register_send_stream(3);
        g.send_streams[0].waker = Some(waker.clone());
        assert!(g.apply_peer_initial_window_delta(100));
        assert!(g.apply_peer_initial_window_delta(-50));
        assert!(!g.apply_peer_initial_window_delta(H2_MAX_WINDOW_SIZE));
        g.conn_send_waiters.push(waker.clone());
        g.wake_conn_senders();
        g.recv_streams.push(H2RecvStreamEntry {
            stream_id: 1,
            body: Vec::with_capacity(32),
            end_stream: false,
            reset: false,
            recv_window: 1024,
            recv_consumed: 0,
            waker: Some(waker.clone()),
        });
        g.recv_streams.push(H2RecvStreamEntry {
            stream_id: 5,
            body: Vec::new(),
            end_stream: false,
            reset: false,
            recv_window: 1024,
            recv_consumed: 0,
            waker: None,
        });
        g.send_streams[0].waker = Some(waker.clone());
        g.mark_stream_reset(1);
        g.mark_stream_reset(999);
        g.remove_recv_stream(1);
        assert!(matches!(
            g.poll_write_data(&mut cx, 3, &[], false),
            Poll::Ready(Ok(0))
        ));
        assert!(matches!(
            g.poll_write_data(&mut cx, 999, b"x", false),
            Poll::Ready(Err(_))
        ));
        assert!(matches!(
            g.poll_write_data(&mut cx, 1, b"x", false),
            Poll::Ready(Err(_))
        ));
        let saved_out: Vec<u8> = mem::take(&mut g.out_buf);
        g.out_buf.resize(H2_MAX_SEND_BUFFER_SIZE, 0);
        assert!(matches!(
            g.poll_write_data(&mut cx, 3, b"x", false),
            Poll::Pending
        ));
        g.out_buf = saved_out;
        g.send_streams[0].send_window = 0;
        assert!(matches!(
            g.poll_write_data(&mut cx, 3, b"x", false),
            Poll::Pending
        ));
        g.send_streams[0].send_window = 10;
        g.conn_send_window = 0;
        assert!(matches!(
            g.poll_write_data(&mut cx, 3, b"x", false),
            Poll::Pending
        ));
        g.conn_send_window = 100;
        g.peer_max_frame_size = 3;
        assert!(matches!(
            g.poll_write_data(&mut cx, 3, b"abcdef", true),
            Poll::Ready(Ok(6))
        ));
        g.peer_max_frame_size = H2_MIN_MAX_FRAME_SIZE;
        g.register_send_stream(7);
        assert!(matches!(
            g.poll_write_data(&mut cx, 7, &[], true),
            Poll::Ready(Ok(0))
        ));
        g.register_send_stream(9);
        g.send_streams[0].waker = Some(waker.clone());
        g.conn_send_waiters.push(waker.clone());
        g.mark_closed();
        assert!(matches!(
            g.poll_write_data(&mut cx, 9, b"x", false),
            Poll::Ready(Err(_))
        ));
    }
    let open_conn: Arc<H2ConnCell> = Arc::new(H2ConnCell::new(H2ConnShared::new(65_536)));
    let mut tr: H2DirectTransport = H2DirectTransport::new(
        peers,
        H2DirectState {
            conn: Arc::clone(&open_conn),
            stream_id: 1,
            pending_head: Vec::with_capacity(MAX_POOLED_BUFFER_CAPACITY + 16),
            pending_body: Vec::with_capacity(MAX_POOLED_BUFFER_CAPACITY + 16),
            pending_body_offset: 0,
            hpack_scratch: Vec::with_capacity(H2_HPACK_SCRATCH_MAX_CAP + 16),
            head_sent: false,
            suppress_body: false,
            is_head: false,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            registered_send: false,
        },
    );
    assert!(!format!("{tr:?}").is_empty());
    assert_eq!(tr.peer_addr().unwrap(), peers.remote);
    assert_eq!(tr.local_addr().unwrap(), peers.local);
    assert!(tr.as_any_mut().is_some());
    assert!(tr.supports_direct_response());
    let mut rbuf_raw: [u8; 8] = [0; 8];
    let mut rbuf: ReadBuf<'_> = ReadBuf::new(&mut rbuf_raw);
    assert!(matches!(
        Pin::new(&mut tr).poll_read(&mut cx, &mut rbuf),
        Poll::Ready(Ok(()))
    ));
    tr.state.release();
    assert_eq!(tr.state.pending_head.capacity(), 0);
    assert_eq!(tr.state.pending_body.capacity(), 0);
    assert_eq!(tr.state.hpack_scratch.capacity(), 0);
    tr.state.pending_head = Vec::with_capacity(MAX_POOLED_BUFFER_CAPACITY + 16);
    tr.state.release();
    assert_eq!(tr.state.pending_head.capacity(), 0);
    tr.state.hpack_scratch = Vec::with_capacity(H2_HPACK_SCRATCH_MAX_CAP + 16);
    tr.state.release();
    assert_eq!(tr.state.hpack_scratch.capacity(), 0);
    assert!(tr.reinit(&conn_arc2, 3, peers_alt, false));
    assert!(!tr.reinit(&conn_arc2, 5, peers_alt, false));
    let mut resp_ok: Response = Response::default();
    resp_ok.set_body(b"hi".as_slice());
    assert!(matches!(
        Pin::new(&mut tr).poll_write_response(&mut cx, &mut resp_ok, false),
        Some(Poll::Ready(Ok(())))
    ));
    assert!(
        Pin::new(&mut tr)
            .poll_write_response(&mut cx, &mut resp_ok, false)
            .is_none()
    );
    tr.reinit(&open_conn, 7, peers, false);
    let mut resp_bad_st: Response = Response::default();
    resp_bad_st.set_status_code(99);
    assert!(matches!(
        Pin::new(&mut tr).poll_write_response(&mut cx, &mut resp_bad_st, false),
        Some(Poll::Ready(Err(_)))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_write_response(&mut cx, &mut resp_ok, false),
        Some(Poll::Ready(Err(_)))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, b"x"),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_flush(&mut cx),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_shutdown(&mut cx),
        Poll::Ready(Err(_))
    ));
    tr.reinit(&open_conn, 9, peers, true);
    let mut resp_head_direct: Response = Response::default();
    resp_head_direct.set_body(b"suppressed".as_slice());
    assert!(matches!(
        Pin::new(&mut tr).poll_write_response(&mut cx, &mut resp_head_direct, false),
        Some(Poll::Ready(Ok(())))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_shutdown(&mut cx),
        Poll::Ready(Ok(()))
    ));
    tr.reinit(&open_conn, 9, peers, false);
    let mut resp_te: Response = Response::default();
    resp_te.set_header(TRANSFER_ENCODING, "chunked");
    assert!(
        Pin::new(&mut tr)
            .poll_write_response(&mut cx, &mut resp_te, false)
            .is_none()
    );
    tr.reinit(&open_conn, 11, peers, false);
    open_conn.lock().peer_initial_window_size = 2;
    let mut resp_bp: Response = Response::default();
    resp_bp.set_body(b"abcdef".as_slice());
    assert!(matches!(
        Pin::new(&mut tr).poll_write_response(&mut cx, &mut resp_bp, false),
        Some(Poll::Pending)
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_write_response(&mut cx, &mut resp_bp, false),
        Some(Poll::Pending)
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_flush(&mut cx),
        Poll::Pending
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_shutdown(&mut cx),
        Poll::Pending
    ));
    open_conn.lock().send_streams[0].send_window = 10;
    assert!(matches!(
        Pin::new(&mut tr).poll_write_response(&mut cx, &mut resp_bp, false),
        Some(Poll::Ready(Ok(())))
    ));
    open_conn.lock().peer_initial_window_size = H2_DEFAULT_WINDOW_SIZE;
    tr.reinit(&conn_arc, 13, peers, false);
    assert!(matches!(
        Pin::new(&mut tr).poll_write_response(&mut cx, &mut resp_ok, false),
        Some(Poll::Ready(Err(_)))
    ));
    tr.reinit(&open_conn, 15, peers, false);
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, &[]),
        Poll::Ready(Ok(0))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_shutdown(&mut cx),
        Poll::Ready(Err(_))
    ));
    tr.reinit(&open_conn, 17, peers, false);
    let fast_wire: Vec<u8> = [
        FAST_PROTOCOL_H2_200_PREFIX,
        b"2",
        FAST_PROTOCOL_DEFAULT_SUFFIX,
        b"ok",
    ]
    .concat();
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, &fast_wire),
        Poll::Ready(Ok(n)) if n == fast_wire.len()
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, &[]),
        Poll::Ready(Ok(0))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_shutdown(&mut cx),
        Poll::Ready(Ok(()))
    ));
    tr.reinit(&conn_arc, 19, peers, false);
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, &fast_wire),
        Poll::Ready(Err(_))
    ));
    tr.reinit(&open_conn, 21, peers, false);
    let mut huge_head: Vec<u8> = vec![b'A'; RESPONSE_HEAD_MAX + 8];
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, &huge_head),
        Poll::Ready(Err(_))
    ));
    tr.reinit(&open_conn, 23, peers, false);
    huge_head.extend_from_slice(b"\r\n\r\n");
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, &huge_head),
        Poll::Ready(Err(_))
    ));
    tr.reinit(&open_conn, 25, peers, false);
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, b"NOPE 200 OK\r\n\r\n"),
        Poll::Ready(Err(_))
    ));
    tr.reinit(&open_conn, 27, peers, false);
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, b"HTTP/1.1 200 OK\r\n"),
        Poll::Ready(Ok(17))
    ));
    assert!(
        Pin::new(&mut tr)
            .poll_write_response(&mut cx, &mut resp_ok, false)
            .is_none()
    );
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, b"X-A: 1\r\n"),
        Poll::Ready(Ok(8))
    ));
    open_conn.lock().peer_initial_window_size = 2;
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, b"Content-Length: 5\r\n\r\nhello"),
        Poll::Ready(Ok(26))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, b"x"),
        Poll::Pending
    ));
    open_conn.lock().mark_stream_reset(27);
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, b"x"),
        Poll::Ready(Err(_))
    ));
    open_conn.lock().peer_initial_window_size = H2_DEFAULT_WINDOW_SIZE;
    tr.reinit(&open_conn, 29, peers, false);
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, &vec![b'x'; RESPONSE_HEAD_MAX]),
        Poll::Ready(Ok(n)) if n == RESPONSE_HEAD_MAX
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, b"more"),
        Poll::Ready(Err(_))
    ));
    tr.reinit(&open_conn, 31, peers, false);
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, b"NOPE "),
        Poll::Ready(Ok(5))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, b"200 OK\r\n\r\n"),
        Poll::Ready(Err(_))
    ));
    tr.reinit(&open_conn, 33, peers, true);
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, b"HTTP/1.1 200 OK\r\n"),
        Poll::Ready(Ok(17))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, b"Content-Length: 4\r\n\r\nbody"),
        Poll::Ready(Ok(25))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, b"body"),
        Poll::Ready(Ok(4))
    ));
    tr.state.set_pending_body(b"suppressed".to_vec());
    tr.state.set_pending_body_offset(0);
    assert!(matches!(
        tr.state.poll_drain_pending_body(&mut cx),
        Poll::Ready(Ok(()))
    ));
    tr.reinit(&open_conn, 34, peers, false);
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, b"HTTP/1.1 200 OK\r\n"),
        Poll::Ready(Ok(17))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, b"Content-Length: 4\r\n\r\nbody"),
        Poll::Ready(Ok(25))
    ));
    tr.reinit(&open_conn, 34, peers, false);
    open_conn.lock().peer_max_frame_size = 2;
    assert_eq!(
        tr.state
            .emit_encoded_head_and_inline_body(
                &mut cx,
                H2EncodedResponseMeta {
                    announced_len: Some(4),
                    suppress_body: false,
                },
                &[0x88],
                b"abcd",
            )
            .unwrap(),
        4
    );
    open_conn.lock().peer_max_frame_size = H2_MIN_MAX_FRAME_SIZE;
    tr.reinit(&open_conn, 34, peers, false);
    let saved_cwin: i64 = open_conn.lock().conn_send_window;
    open_conn.lock().conn_send_window = 2;
    assert_eq!(
        tr.state
            .emit_encoded_head_and_inline_body(
                &mut cx,
                H2EncodedResponseMeta {
                    announced_len: Some(4),
                    suppress_body: false,
                },
                &[0x88],
                b"abcd",
            )
            .unwrap(),
        2
    );
    tr.state.reset();
    open_conn.lock().conn_send_window = saved_cwin;
    tr.reinit(&open_conn, 34, peers, false);
    {
        let mut g: H2ConnLockGuard<'_> = open_conn.lock();
        g.out_buf.resize(H2_MAX_SEND_BUFFER_SIZE, 0);
        g.out_pos = 0;
    }
    assert_eq!(
        tr.state
            .emit_encoded_head_and_inline_body(
                &mut cx,
                H2EncodedResponseMeta {
                    announced_len: Some(2),
                    suppress_body: false,
                },
                &[0x88],
                b"hi",
            )
            .unwrap(),
        0
    );
    tr.state.reset();
    open_conn.lock().out_buf.clear();
    tr.reinit(&conn_arc, 34, peers, false);
    tr.state.reset();
    tr.reinit(&open_conn, 35, peers, false);
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n"),
        Poll::Ready(Ok(38))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, b"12345"),
        Poll::Ready(Err(_))
    ));
    tr.reinit(&open_conn, 37, peers, false);
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n12"),
        Poll::Ready(Ok(40))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_shutdown(&mut cx),
        Poll::Ready(Err(_))
    ));
    tr.reinit(&open_conn, 39, peers, false);
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, b"HTTP/1.1 200 OK\r\n\r\n"),
        Poll::Ready(Ok(19))
    ));
    assert!(matches!(
        Pin::new(&mut tr).poll_shutdown(&mut cx),
        Poll::Ready(Ok(()))
    ));
    let closed_after_head: Arc<H2ConnCell> = Arc::new(H2ConnCell::new(H2ConnShared::new(65_536)));
    tr.reinit(&closed_after_head, 41, peers, false);
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, b"HTTP/1.1 200 OK\r\n\r\n"),
        Poll::Ready(Ok(19))
    ));
    closed_after_head.lock().mark_closed();
    assert!(matches!(
        Pin::new(&mut tr).poll_shutdown(&mut cx),
        Poll::Ready(Err(_))
    ));
    tr.reinit(&open_conn, 43, peers, false);
    assert!(
        tr.state
            .emit_encoded_head_and_inline_body(
                &mut cx,
                H2EncodedResponseMeta {
                    announced_len: Some(2),
                    suppress_body: false,
                },
                &[0x88],
                b"1234",
            )
            .is_err()
    );
    tr.reinit(&open_conn, 45, peers, false);
    tr.state.set_head_sent(true);
    assert!(
        tr.state
            .emit_encoded_head_and_inline_body(
                &mut cx,
                H2EncodedResponseMeta {
                    announced_len: Some(0),
                    suppress_body: false,
                },
                &[0x88],
                b"",
            )
            .is_err()
    );
    tr.reinit(&open_conn, 47, peers, false);
    open_conn.lock().peer_initial_window_size = 0;
    assert_eq!(
        tr.state
            .emit_encoded_head_and_inline_body(
                &mut cx,
                H2EncodedResponseMeta {
                    announced_len: Some(3),
                    suppress_body: false,
                },
                &[0x88],
                b"abc",
            )
            .unwrap(),
        0
    );
    open_conn.lock().peer_initial_window_size = H2_DEFAULT_WINDOW_SIZE;
    tr.reinit(&open_conn, 49, peers, false);
    tr.state.set_pending_body(b"ab".to_vec());
    tr.state.set_pending_body_offset(0);
    open_conn.lock().register_send_stream(49);
    tr.state.set_head_sent(true);
    assert!(matches!(
        Pin::new(&mut tr).poll_write(&mut cx, b"cd"),
        Poll::Ready(Ok(2))
    ));
    tr.reinit(&open_conn, 51, peers, false);
    open_conn.lock().register_send_stream(51);
    open_conn.lock().mark_stream_reset(51);
    tr.state.set_pending_body(b"ab".to_vec());
    tr.state.set_pending_body_offset(0);
    tr.state.set_head_sent(true);
    assert!(matches!(
        Pin::new(&mut tr).poll_shutdown(&mut cx),
        Poll::Ready(Err(_))
    ));
    tr.reinit(&open_conn, 0, peers, false);
    drop(tr);
    H2_STREAM_POOL.with(|p: &RefCell<Vec<Stream>>| p.borrow_mut().clear());
    let mut slot: Option<Stream> = None;
    let cfg_a: RequestConfig = RequestConfig::default();
    let mut cfg_b: RequestConfig = RequestConfig::default();
    cfg_b.set_max_body_size(1234);
    let s1: &mut Stream = H2StreamGuard::bind_slot(&mut slot, &open_conn, 53, peers, cfg_a, false);
    assert!(!H2StreamGuard::finish_bound_sync(s1));
    H2StreamGuard::finish_bound_slow(s1).await;
    let s2: &mut Stream =
        H2StreamGuard::bind_slot(&mut slot, &open_conn, 55, peers_alt, cfg_a, false);
    H2StreamGuard::release_transport(s2);
    let owned_s: Stream = slot.take().unwrap();
    H2StreamGuard::recycle_stream(owned_s);
    let mut slot_match: Option<Stream> = None;
    let _: &mut Stream =
        H2StreamGuard::bind_slot(&mut slot_match, &open_conn, 57, peers, cfg_a, false);
    let mut slot_mis: Option<Stream> = None;
    H2StreamGuard::recycle_stream(slot_match.take().unwrap());
    let _: &mut Stream =
        H2StreamGuard::bind_slot(&mut slot_mis, &open_conn, 59, peers, cfg_b, false);
    let mut pool_batch: Vec<Stream> = Vec::new();
    for i in 0..(MAX_POOLED_CONTEXTS + 2) {
        let mut tmp: Option<Stream> = None;
        let _: &mut Stream =
            H2StreamGuard::bind_slot(&mut tmp, &open_conn, 61 + i as u32, peers, cfg_a, false);
        pool_batch.push(tmp.take().unwrap());
    }
    for s in pool_batch {
        H2StreamGuard::recycle_stream(s);
    }
    H2_STREAM_POOL.with(|p: &RefCell<Vec<Stream>>| p.borrow_mut().clear());
}

#[tokio::test]
async fn h2_engine_handshake_frames_and_body_collection_full_coverage() {
    let waker: &'static Waker = Waker::noop();
    let mut cx: task::Context<'_> = task::Context::from_waker(waker);
    let cfg: RequestConfig = RequestConfig::default();
    let io_w0: MockH2Io = MockH2Io::new(vec![], vec![Poll::Ready(Ok(0))]);
    assert!(handshake_h2(io_w0, &cfg).await.is_err());
    let io_werr: MockH2Io = MockH2Io::new(vec![], vec![Poll::Ready(Err(io::Error::other("w")))]);
    assert!(handshake_h2(io_werr, &cfg).await.is_err());
    let io_rerr: MockH2Io = MockH2Io::new(
        vec![Poll::Ready(Err(io::Error::other("r")))],
        vec![Poll::Pending, Poll::Ready(Ok(100))],
    );
    assert!(handshake_h2(io_rerr, &cfg).await.is_err());
    let io_eof: MockH2Io = MockH2Io::new(vec![Poll::Pending, Poll::Ready(Ok(vec![]))], vec![]);
    assert!(handshake_h2(io_eof, &cfg).await.is_err());
    let io_bad: MockH2Io = MockH2Io::new(
        vec![Poll::Ready(Ok(b"GET / HTTP/1.1\r\n".to_vec()))],
        vec![],
    );
    assert!(handshake_h2(io_bad, &cfg).await.is_err());
    let io_split_ok: MockH2Io = MockH2Io::new(
        vec![
            Poll::Ready(Ok(H2_CLIENT_PREFACE[..10].to_vec())),
            Poll::Pending,
            Poll::Ready(Ok(H2_CLIENT_PREFACE[10..].to_vec())),
        ],
        vec![Poll::Ready(Ok(5)), Poll::Pending, Poll::Ready(Ok(100))],
    );
    assert!(handshake_h2(io_split_ok, &cfg).await.is_ok());
    let flush_shared: Arc<H2ConnCell> = Arc::new(H2ConnCell::new(H2ConnShared::new(65_536)));
    {
        let mut g: H2ConnLockGuard<'_> = flush_shared.lock();
        g.out_buf.clear();
        g.out_pos = 0;
    }
    let mut mio_ok: MockH2Io = MockH2Io::new(vec![], vec![]);
    assert_eq!(
        poll_flush_h2_out(&mut mio_ok, &flush_shared, &mut cx),
        (false, false, true)
    );
    {
        let mut g: H2ConnLockGuard<'_> = flush_shared.lock();
        g.out_buf.extend_from_slice(b"hello world");
        g.conn_send_waiters.push(waker.clone());
    }
    let mut mio_part: MockH2Io = MockH2Io::new(vec![], vec![Poll::Ready(Ok(4)), Poll::Pending]);
    assert_eq!(
        poll_flush_h2_out(&mut mio_part, &flush_shared, &mut cx),
        (false, true, false)
    );
    let mut mio_part_nowait: MockH2Io =
        MockH2Io::new(vec![], vec![Poll::Ready(Ok(1)), Poll::Pending]);
    assert_eq!(
        poll_flush_h2_out(&mut mio_part_nowait, &flush_shared, &mut cx),
        (false, false, false)
    );
    {
        let mut g: H2ConnLockGuard<'_> = flush_shared.lock();
        g.out_buf.resize(H2_MAX_SEND_BUFFER_SIZE, 0);
        g.out_pos = 0;
        g.conn_send_waiters.push(waker.clone());
    }
    let mut mio_part_big: MockH2Io = MockH2Io::new(vec![], vec![Poll::Ready(Ok(1)), Poll::Pending]);
    assert_eq!(
        poll_flush_h2_out(&mut mio_part_big, &flush_shared, &mut cx),
        (false, false, false)
    );
    {
        let mut g: H2ConnLockGuard<'_> = flush_shared.lock();
        g.out_buf.truncate(10);
        g.out_pos = 0;
    }
    let mut mio_pend: MockH2Io = MockH2Io::new(vec![], vec![Poll::Pending]);
    assert_eq!(
        poll_flush_h2_out(&mut mio_pend, &flush_shared, &mut cx),
        (false, false, false)
    );
    {
        flush_shared.lock().conn_send_waiters.push(waker.clone());
    }
    let mut mio_done: MockH2Io = MockH2Io::new(vec![], vec![Poll::Ready(Ok(100))]);
    assert_eq!(
        poll_flush_h2_out(&mut mio_done, &flush_shared, &mut cx),
        (false, true, true)
    );
    flush_shared.lock().out_buf.extend_from_slice(b"x");
    let mut mio_zero: MockH2Io = MockH2Io::new(vec![], vec![Poll::Ready(Ok(0))]);
    assert_eq!(
        poll_flush_h2_out(&mut mio_zero, &flush_shared, &mut cx),
        (true, false, false)
    );
    let mut mio_err: MockH2Io =
        MockH2Io::new(vec![], vec![Poll::Ready(Err(io::Error::other("e")))]);
    assert_eq!(
        poll_flush_h2_out(&mut mio_err, &flush_shared, &mut cx),
        (true, false, false)
    );
    let sh: Arc<H2ConnCell> = Arc::new(H2ConnCell::new(H2ConnShared::new(65_536)));
    assert!(handle_h2_settings_frame(&[0], H2_FLAG_ACK, &sh).is_err());
    assert!(handle_h2_settings_frame(&[], H2_FLAG_ACK, &sh).is_ok());
    assert!(handle_h2_settings_frame(&[0, 1], 0, &sh).is_err());
    assert!(handle_h2_settings_frame(&[0, 2, 0, 0, 0, 2], 0, &sh).is_err());
    assert!(handle_h2_settings_frame(&[0, 2, 0, 0, 0, 0], 0, &sh).is_ok());
    assert!(handle_h2_settings_frame(&[0, 4, 0x80, 0, 0, 0], 0, &sh).is_err());
    sh.lock().register_send_stream(1);
    sh.lock().send_streams[0].send_window = H2_MAX_WINDOW_SIZE;
    assert!(handle_h2_settings_frame(&[0, 4, 0, 1, 0, 0], 0, &sh).is_err());
    sh.lock().send_streams.clear();
    assert!(handle_h2_settings_frame(&[0, 5, 0, 0, 0, 1], 0, &sh).is_err());
    assert!(handle_h2_settings_frame(&[0, 5, 0, 0x40, 0, 0], 0, &sh).is_ok());
    assert!(handle_h2_settings_frame(&[0, 9, 0, 0, 0, 1], 0, &sh).is_ok());
    assert!(handle_h2_window_update(0, &[0, 0], 1, &sh).is_err());
    assert!(handle_h2_window_update(0, &[0, 0, 0, 0], 1, &sh).is_err());
    assert!(handle_h2_window_update(0, &[0x7F, 0xFF, 0xFF, 0xFF], 1, &sh).is_err());
    assert!(handle_h2_window_update(0, &[0, 0, 0, 10], 1, &sh).is_ok());
    assert!(handle_h2_window_update(5, &[0, 0, 0, 10], 1, &sh).is_err());
    assert!(handle_h2_window_update(1, &[0, 0, 0, 0], 1, &sh).is_ok());
    sh.lock().register_send_stream(1);
    assert!(handle_h2_window_update(1, &[0, 0, 0, 5], 1, &sh).is_ok());
    sh.lock().send_streams[0].waker = Some(waker.clone());
    assert!(handle_h2_window_update(1, &[0, 0, 0, 10], 1, &sh).is_ok());
    assert!(handle_h2_window_update(1, &[0x7F, 0xFF, 0xFF, 0xFF], 1, &sh).is_ok());
    sh.lock().remove_send_stream(1);
    assert!(handle_h2_window_update(1, &[0, 0, 0, 1], 1, &sh).is_ok());
    assert!(handle_h2_data_frame(0, 0, b"a", 1, &sh).is_err());
    assert!(handle_h2_data_frame(3, 0, b"a", 1, &sh).is_err());
    assert!(handle_h2_data_frame(1, H2_FLAG_PADDED, &[], 1, &sh).is_err());
    assert!(handle_h2_data_frame(1, H2_FLAG_PADDED, &[2, b'a'], 1, &sh).is_err());
    assert!(handle_h2_data_frame(1, H2_FLAG_PADDED, &[1, b'a', 0], 1, &sh).is_ok());
    {
        let mut g: H2ConnLockGuard<'_> = sh.lock();
        g.conn_recv_window = 1;
    }
    assert!(handle_h2_data_frame(1, 0, b"ab", 1, &sh).is_err());
    {
        let mut g: H2ConnLockGuard<'_> = sh.lock();
        g.conn_recv_window = H2_INITIAL_CONNECTION_WINDOW_SIZE as usize;
        g.conn_recv_consumed = (H2_INITIAL_CONNECTION_WINDOW_SIZE as usize) / 2;
        g.recv_streams.push(H2RecvStreamEntry {
            stream_id: 1,
            body: Vec::new(),
            end_stream: false,
            reset: false,
            recv_window: 1,
            recv_consumed: 0,
            waker: None,
        });
    }
    assert!(handle_h2_data_frame(1, 0, b"ab", 1, &sh).is_ok());
    {
        let mut g: H2ConnLockGuard<'_> = sh.lock();
        g.recv_streams.clear();
        g.recv_streams.push(H2RecvStreamEntry {
            stream_id: 1,
            body: Vec::new(),
            end_stream: false,
            reset: false,
            recv_window: H2_INITIAL_STREAM_WINDOW_SIZE as usize,
            recv_consumed: (H2_INITIAL_STREAM_WINDOW_SIZE as usize) / 2,
            waker: Some(waker.clone()),
        });
    }
    assert!(handle_h2_data_frame(1, 0, b"xy", 1, &sh).is_ok());
    assert!(handle_h2_data_frame(1, H2_FLAG_END_STREAM, b"", 1, &sh).is_ok());
    assert!(extract_h2_headers_fragment(1, H2_FLAG_PADDED, &[]).is_err());
    assert!(extract_h2_headers_fragment(1, H2_FLAG_PADDED, &[5, b'a']).is_err());
    assert_eq!(
        extract_h2_headers_fragment(1, H2_FLAG_PADDED, &[1, b'a', b'b', 0]).unwrap(),
        b"ab"
    );
    assert!(extract_h2_headers_fragment(1, H2_FLAG_PRIORITY, &[0, 0, 0]).is_err());
    assert!(extract_h2_headers_fragment(1, H2_FLAG_PRIORITY, &[0, 0, 0, 1, 16]).is_err());
    assert_eq!(
        extract_h2_headers_fragment(1, H2_FLAG_PRIORITY, &[0, 0, 0, 0, 16, b'z']).unwrap(),
        b"z"
    );
    let mut slot_with_hdrs: Box<H2ReusableSlot> = Box::new(H2ReusableSlot {
        ctx: take_pooled_context(),
        target: take_target_buffer(),
        stream: None,
        recycled_headers: vec![("k".to_owned(), VecDeque::from(vec!["v".to_owned()]))],
        read_timer: None,
        last_valid_authority: String::new(),
    });
    let mut cached: [Option<Box<H2ReusableSlot>>; H2_CONN_CACHED_SLOTS] =
        [const { None }; H2_CONN_CACHED_SLOTS];
    let mut cached_len: usize = 0;
    for _ in 0..(H2_CONN_CACHED_SLOTS + 1) {
        let s: Box<H2ReusableSlot> = take_h2_slot(&mut cached, &mut cached_len);
        store_or_recycle_h2_slot(&mut cached, &mut cached_len, s);
    }
    let _: &mut Stream = H2StreamGuard::bind_slot(
        &mut slot_with_hdrs.stream,
        &sh,
        1,
        dummy_peers(),
        cfg,
        false,
    );
    recycle_h2_slot(slot_with_hdrs);
    for s in cached.iter_mut().filter_map(Option::take) {
        recycle_h2_slot(s);
    }
    let mut body: Vec<u8> = Vec::new();
    let mut src_empty: Vec<u8> = Vec::new();
    assert!(drain_h2_body_bytes(10, Some(5), &mut body, &mut src_empty).is_ok());
    let mut src_over: Vec<u8> = b"123456".to_vec();
    assert!(drain_h2_body_bytes(10, Some(5), &mut body, &mut src_over).is_err());
    let mut src_low: Vec<u8> = b"ok".to_vec();
    assert!(
        drain_h2_body_bytes(
            DEFAULT_LOW_SECURITY_MAX_BODY_SIZE,
            None,
            &mut body,
            &mut src_low
        )
        .is_ok()
    );
    body.clear();
    assert!(
        try_collect_h2_body_fast(&sh, 99, &cfg, Some(5), false, &mut body)
            .unwrap()
            .is_err()
    );
    assert!(
        try_collect_h2_body_fast(&sh, 99, &cfg, None, false, &mut body)
            .unwrap()
            .is_ok()
    );
    assert!(try_collect_h2_body_fast(&sh, 99, &cfg, None, true, &mut body).is_none());
    {
        let mut g_ec: H2ConnLockGuard<'_> = sh.lock();
        assert!(try_collect_h2_body_fast_mut(&mut g_ec, 99, &cfg, None, true, &mut body).is_none());
    }
    {
        let mut g: H2ConnLockGuard<'_> = sh.lock();
        g.recv_streams.clear();
        g.recv_streams.push(H2RecvStreamEntry {
            stream_id: 77,
            body: Vec::new(),
            end_stream: false,
            reset: true,
            recv_window: 1024,
            recv_consumed: 0,
            waker: None,
        });
        g.recv_streams.push(H2RecvStreamEntry {
            stream_id: 79,
            body: b"hi".to_vec(),
            end_stream: true,
            reset: true,
            recv_window: 1024,
            recv_consumed: 0,
            waker: None,
        });
    }
    assert!(
        try_collect_h2_body_fast(&sh, 77, &cfg, None, false, &mut body)
            .unwrap()
            .is_err()
    );
    assert!(
        try_collect_h2_body_fast(&sh, 79, &cfg, Some(2), false, &mut body)
            .unwrap()
            .is_ok()
    );
    body.clear();
    let mut timer: Option<Pin<Box<Sleep>>> = None;
    let low_cfg: RequestConfig = RequestConfig::low_security();
    assert!(
        collect_h2_body_with_timer(&sh, 99, &low_cfg, Some(0), false, &mut body, &mut timer)
            .await
            .is_ok()
    );
    let closed_sh: Arc<H2ConnCell> = Arc::new(H2ConnCell::new(H2ConnShared::new(65_536)));
    closed_sh.lock().mark_closed();
    assert!(
        collect_h2_body_with_timer(&closed_sh, 1, &cfg, Some(5), true, &mut body, &mut timer)
            .await
            .is_err()
    );
    closed_sh.lock().recv_streams.push(H2RecvStreamEntry {
        stream_id: 11,
        body: Vec::new(),
        end_stream: false,
        reset: false,
        recv_window: 1024,
        recv_consumed: 0,
        waker: None,
    });
    assert!(
        collect_h2_body_with_timer(&closed_sh, 11, &cfg, None, false, &mut body, &mut timer)
            .await
            .is_err()
    );
    let drain_err_sh: Arc<H2ConnCell> = Arc::new(H2ConnCell::new(H2ConnShared::new(65_536)));
    drain_err_sh.lock().recv_streams.push(H2RecvStreamEntry {
        stream_id: 13,
        body: b"123456".to_vec(),
        end_stream: false,
        reset: false,
        recv_window: 1024,
        recv_consumed: 0,
        waker: None,
    });
    assert!(
        collect_h2_body_with_timer(
            &drain_err_sh,
            13,
            &cfg,
            Some(2),
            false,
            &mut body,
            &mut timer
        )
        .await
        .is_err()
    );
    let reset_sh: Arc<H2ConnCell> = Arc::new(H2ConnCell::new(H2ConnShared::new(65_536)));
    reset_sh.lock().recv_streams.push(H2RecvStreamEntry {
        stream_id: 3,
        body: Vec::new(),
        end_stream: false,
        reset: true,
        recv_window: 1024,
        recv_consumed: 0,
        waker: None,
    });
    assert!(
        collect_h2_body_with_timer(&reset_sh, 3, &cfg, None, false, &mut body, &mut timer)
            .await
            .is_err()
    );
    let mut srv: Server = Server::default();
    srv.route::<FastH2Route>("/fast");
    srv.route::<SlowH2Route>("/slow");
    srv.route::<GatedH2Route>("/gated");
    let (_sh_tx_err, sh_rx_err): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    serve_h2_connection::<DuplexStream>(
        build_env(srv.clone(), cfg),
        dummy_peers(),
        Err("boom".to_owned()),
        sh_rx_err,
    )
    .await;
    let mut wire_bad_first: Vec<u8> = H2_CLIENT_PREFACE.to_vec();
    wire_bad_first.extend_from_slice(&build_h2_frame(H2_FRAME_PING, 0, 0, &[0; 8]));
    assert!(
        !run_raw_h2_session(srv.clone(), cfg, wire_bad_first)
            .await
            .is_empty()
    );
    let mut wire_bad_first_sid: Vec<u8> = H2_CLIENT_PREFACE.to_vec();
    wire_bad_first_sid.extend_from_slice(&build_h2_frame(H2_FRAME_SETTINGS, 0, 1, &[]));
    assert!(
        !run_raw_h2_session(srv.clone(), cfg, wire_bad_first_sid)
            .await
            .is_empty()
    );
    let mut wire_bad_first_ack: Vec<u8> = H2_CLIENT_PREFACE.to_vec();
    wire_bad_first_ack.extend_from_slice(&build_h2_frame(H2_FRAME_SETTINGS, H2_FLAG_ACK, 0, &[]));
    assert!(
        !run_raw_h2_session(srv.clone(), cfg, wire_bad_first_ack)
            .await
            .is_empty()
    );
    let mut wire_oversized: Vec<u8> = H2_CLIENT_PREFACE.to_vec();
    wire_oversized.extend_from_slice(&build_h2_frame(H2_FRAME_SETTINGS, 0, 0, &[]));
    wire_oversized.extend_from_slice(&[0x01, 0x00, 0x00, H2_FRAME_DATA, 0, 0, 0, 0, 1]);
    assert!(
        !run_raw_h2_session(srv.clone(), cfg, wire_oversized)
            .await
            .is_empty()
    );
    let mut wire_misc: Vec<u8> = H2_CLIENT_PREFACE.to_vec();
    wire_misc.extend_from_slice(&build_h2_frame(H2_FRAME_SETTINGS, 0, 0, &[]));
    wire_misc.extend_from_slice(&build_h2_frame(
        H2_FRAME_PING,
        0,
        0,
        &[1, 2, 3, 4, 5, 6, 7, 8],
    ));
    wire_misc.extend_from_slice(&build_h2_frame(H2_FRAME_PING, H2_FLAG_ACK, 0, &[0; 8]));
    wire_misc.extend_from_slice(&build_h2_frame(H2_FRAME_PRIORITY, 0, 1, &[0, 0, 0, 0, 16]));
    wire_misc.extend_from_slice(&build_h2_frame(H2_FRAME_PRIORITY, 0, 1, &[0, 0, 0, 1, 16]));
    wire_misc.extend_from_slice(&build_h2_frame(0xFF, 0, 0, &[1, 2]));
    let mut hdr_post: Vec<u8> = vec![0x83, 0x87];
    encode_hpack_lit_raw(&mut hdr_post, ":path", "/fast", false);
    wire_misc.extend_from_slice(&build_h2_frame(H2_FRAME_HEADERS, 0, 1, &hdr_post[..2]));
    wire_misc.extend_from_slice(&build_h2_frame(
        H2_FRAME_CONTINUATION,
        0,
        1,
        &hdr_post[2..4],
    ));
    wire_misc.extend_from_slice(&build_h2_frame(
        H2_FRAME_CONTINUATION,
        H2_FLAG_END_HEADERS,
        1,
        &hdr_post[4..],
    ));
    wire_misc.extend_from_slice(&build_h2_frame(H2_FRAME_DATA, 0, 1, b"abc"));
    let mut trailer_ok: Vec<u8> = Vec::new();
    encode_hpack_lit_raw(&mut trailer_ok, "x-tr", "1", false);
    wire_misc.extend_from_slice(&build_h2_frame(
        H2_FRAME_HEADERS,
        H2_FLAG_END_STREAM | H2_FLAG_END_HEADERS,
        1,
        &trailer_ok,
    ));
    let mut hdr_post2: Vec<u8> = vec![0x83, 0x87];
    encode_hpack_lit_raw(&mut hdr_post2, ":path", "/fast", false);
    wire_misc.extend_from_slice(&build_h2_frame(
        H2_FRAME_HEADERS,
        H2_FLAG_END_HEADERS,
        3,
        &hdr_post2,
    ));
    wire_misc.extend_from_slice(&build_h2_frame(
        H2_FRAME_HEADERS,
        H2_FLAG_END_STREAM | H2_FLAG_END_HEADERS,
        3,
        &[0x88],
    ));
    let mut hdr_post3: Vec<u8> = vec![0x83, 0x87];
    encode_hpack_lit_raw(&mut hdr_post3, ":path", "/fast", false);
    wire_misc.extend_from_slice(&build_h2_frame(
        H2_FRAME_HEADERS,
        H2_FLAG_END_HEADERS,
        5,
        &hdr_post3,
    ));
    wire_misc.extend_from_slice(&build_h2_frame(
        H2_FRAME_RST_STREAM,
        0,
        5,
        &0u32.to_be_bytes(),
    ));
    wire_misc.extend_from_slice(&build_h2_frame(H2_FRAME_GOAWAY, 0, 0, &[0; 8]));
    assert!(
        !run_raw_h2_session(srv.clone(), cfg, wire_misc)
            .await
            .is_empty()
    );
    let (mut cl_live, srv_live): (DuplexStream, DuplexStream) = duplex(64 * 1024);
    let (_sh_live_tx, sh_live_rx): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    let mut fast_to_cfg: RequestConfig = RequestConfig::default();
    fast_to_cfg.set_read_timeout_ms(20);
    let srv_live_clone: Server = srv.clone();
    let srv_live_task: JoinHandle<()> = spawn(async move {
        let conn: Result<H2Connection<DuplexStream>, String> =
            handshake_h2(srv_live, &fast_to_cfg).await;
        serve_h2_connection(
            build_env(srv_live_clone, fast_to_cfg),
            dummy_peers(),
            conn,
            sh_live_rx,
        )
        .await;
    });
    cl_live.write_all(H2_CLIENT_PREFACE).await.unwrap();
    cl_live
        .write_all(&build_h2_frame(H2_FRAME_SETTINGS, 0, 0, &[]))
        .await
        .unwrap();
    cl_live
        .write_all(&build_h2_frame(
            H2_FRAME_HEADERS,
            H2_FLAG_END_HEADERS,
            1,
            &hdr_post3,
        ))
        .await
        .unwrap();
    sleep(Duration::from_millis(5)).await;
    cl_live
        .write_all(&build_h2_frame(
            H2_FRAME_HEADERS,
            H2_FLAG_END_STREAM | H2_FLAG_END_HEADERS,
            1,
            &trailer_ok,
        ))
        .await
        .unwrap();
    cl_live
        .write_all(&build_h2_frame(
            H2_FRAME_HEADERS,
            H2_FLAG_END_HEADERS,
            3,
            &hdr_post3,
        ))
        .await
        .unwrap();
    cl_live
        .write_all(&build_h2_frame(
            H2_FRAME_HEADERS,
            H2_FLAG_END_STREAM,
            3,
            &[],
        ))
        .await
        .unwrap();
    sleep(Duration::from_millis(30)).await;
    cl_live
        .write_all(&build_h2_frame(
            H2_FRAME_CONTINUATION,
            H2_FLAG_END_HEADERS,
            3,
            &trailer_ok,
        ))
        .await
        .unwrap();
    cl_live
        .write_all(&build_h2_frame(
            H2_FRAME_HEADERS,
            H2_FLAG_END_HEADERS,
            5,
            &hdr_post3,
        ))
        .await
        .unwrap();
    sleep(Duration::from_millis(5)).await;
    let _: Result<(), io::Error> = cl_live.shutdown().await;
    let mut live_out: Vec<u8> = Vec::new();
    let _: Result<usize, io::Error> = cl_live.read_to_end(&mut live_out).await;
    let _: bool = srv_live_task.await.is_ok();
    let fatal_cases: Vec<Vec<u8>> = vec![
        build_h2_frame(H2_FRAME_DATA, 0, 0, b"a"),
        build_h2_frame(H2_FRAME_HEADERS, H2_FLAG_END_HEADERS, 0, &[0x82]),
        build_h2_frame(H2_FRAME_HEADERS, H2_FLAG_END_HEADERS, 2, &[0x82]),
        [
            build_h2_frame(
                H2_FRAME_HEADERS,
                H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM,
                1,
                &[0x82, 0x87, 0x84],
            ),
            build_h2_frame(
                H2_FRAME_HEADERS,
                H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM,
                1,
                &[0x82],
            ),
        ]
        .concat(),
        [
            build_h2_frame(
                H2_FRAME_HEADERS,
                H2_FLAG_END_HEADERS,
                1,
                &[0x83, 0x87, 0x84],
            ),
            build_h2_frame(H2_FRAME_HEADERS, H2_FLAG_END_HEADERS, 1, &[0x88]),
        ]
        .concat(),
        [
            build_h2_frame(
                H2_FRAME_HEADERS,
                H2_FLAG_END_HEADERS,
                1,
                &[0x83, 0x87, 0x84],
            ),
            build_h2_frame(
                H2_FRAME_HEADERS,
                H2_FLAG_END_STREAM | H2_FLAG_END_HEADERS,
                1,
                &[0x80],
            ),
        ]
        .concat(),
        build_h2_frame(
            H2_FRAME_HEADERS,
            H2_FLAG_PADDED | H2_FLAG_END_HEADERS,
            1,
            &[],
        ),
        build_h2_frame(
            H2_FRAME_HEADERS,
            H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM,
            1,
            &[0x80],
        ),
        [
            build_h2_frame(H2_FRAME_HEADERS, 0, 1, &[0x82]),
            build_h2_frame(H2_FRAME_PING, 0, 0, &[0; 8]),
        ]
        .concat(),
        [
            build_h2_frame(H2_FRAME_HEADERS, 0, 1, &[0x82]),
            build_h2_frame(H2_FRAME_CONTINUATION, H2_FLAG_END_HEADERS, 3, &[0x87]),
        ]
        .concat(),
        build_h2_frame(H2_FRAME_CONTINUATION, H2_FLAG_END_HEADERS, 1, &[0x82]),
        build_h2_frame(H2_FRAME_PRIORITY, 0, 0, &[0; 5]),
        build_h2_frame(H2_FRAME_PRIORITY, 0, 1, &[0; 3]),
        build_h2_frame(H2_FRAME_RST_STREAM, 0, 0, &[0; 4]),
        build_h2_frame(H2_FRAME_RST_STREAM, 0, 9, &[0; 4]),
        [
            build_h2_frame(
                H2_FRAME_HEADERS,
                H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM,
                1,
                &[0x82, 0x87, 0x84],
            ),
            build_h2_frame(H2_FRAME_RST_STREAM, 0, 1, &[0; 2]),
        ]
        .concat(),
        build_h2_frame(H2_FRAME_SETTINGS, 0, 1, &[]),
        build_h2_frame(H2_FRAME_SETTINGS, 0, 0, &[0, 1]),
        build_h2_frame(H2_FRAME_PUSH_PROMISE, 0, 1, &[0; 5]),
        build_h2_frame(H2_FRAME_PING, 0, 1, &[0; 8]),
        build_h2_frame(H2_FRAME_PING, 0, 0, &[0; 4]),
        build_h2_frame(H2_FRAME_GOAWAY, 0, 1, &[0; 8]),
        build_h2_frame(H2_FRAME_GOAWAY, 0, 0, &[0; 4]),
        build_h2_frame(H2_FRAME_WINDOW_UPDATE, 0, 0, &[0; 4]),
    ];
    for case in fatal_cases {
        let mut w: Vec<u8> = H2_CLIENT_PREFACE.to_vec();
        w.extend_from_slice(&build_h2_frame(H2_FRAME_SETTINGS, 0, 0, &[]));
        w.extend_from_slice(&case);
        assert!(!run_raw_h2_session(srv.clone(), cfg, w).await.is_empty());
    }
    let mut tiny_cfg: RequestConfig = RequestConfig::default();
    tiny_cfg
        .set_max_header_count(1)
        .set_max_header_key_size(4)
        .set_max_header_value_size(4)
        .set_max_path_size(4);
    let mut wire_big_cont: Vec<u8> = H2_CLIENT_PREFACE.to_vec();
    wire_big_cont.extend_from_slice(&build_h2_frame(H2_FRAME_SETTINGS, 0, 0, &[]));
    wire_big_cont.extend_from_slice(&build_h2_frame(H2_FRAME_HEADERS, 0, 1, &vec![b'a'; 25_000]));
    wire_big_cont.extend_from_slice(&build_h2_frame(
        H2_FRAME_CONTINUATION,
        0,
        1,
        &vec![b'a'; 25_000],
    ));
    wire_big_cont.extend_from_slice(&build_h2_frame(
        H2_FRAME_CONTINUATION,
        H2_FLAG_END_HEADERS,
        1,
        &vec![b'a'; 25_000],
    ));
    assert!(
        !run_raw_h2_session(srv.clone(), tiny_cfg, wire_big_cont)
            .await
            .is_empty()
    );
    let mut wire_130: Vec<u8> = H2_CLIENT_PREFACE.to_vec();
    wire_130.extend_from_slice(&build_h2_frame(H2_FRAME_SETTINGS, 0, 0, &[]));
    for _ in 0..135usize {
        wire_130.extend_from_slice(&build_h2_frame(H2_FRAME_PING, H2_FLAG_ACK, 0, &[0; 8]));
    }
    assert!(
        !run_raw_h2_session(srv.clone(), cfg, wire_130)
            .await
            .is_empty()
    );
    let mut ticks_chunks: Vec<Poll<io::Result<Vec<u8>>>> = vec![Poll::Ready(Ok([
        H2_CLIENT_PREFACE.to_vec(),
        build_h2_frame(H2_FRAME_SETTINGS, 0, 0, &[]),
    ]
    .concat()))];
    for _ in 0..70usize {
        ticks_chunks.push(Poll::Ready(Ok(build_h2_frame(
            H2_FRAME_PING,
            H2_FLAG_ACK,
            0,
            &[0; 8],
        ))));
    }
    let mio_ticks: MockH2Io = MockH2Io::new(ticks_chunks, vec![]);
    let (_sh_tx_t, sh_rx_t): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    let conn_t: Result<H2Connection<MockH2Io>, String> = handshake_h2(mio_ticks, &cfg).await;
    serve_h2_connection(build_env(srv.clone(), cfg), dummy_peers(), conn_t, sh_rx_t).await;
    let mut full_buf_wire: Vec<u8> = H2_CLIENT_PREFACE.to_vec();
    full_buf_wire.extend_from_slice(&build_h2_frame(H2_FRAME_SETTINGS, 0, 0, &[]));
    let huge_unknown_chunk: Vec<u8> = vec![0u8; H2_READ_BUF_CAP];
    let mio_fullbuf: MockH2Io = MockH2Io::new(
        vec![
            Poll::Ready(Ok(full_buf_wire)),
            Poll::Ready(Ok([
                build_h2_frame(0xFF, 0, 0, &vec![0u8; 16_000]),
                build_h2_frame(0xFF, 0, 0, &vec![0u8; 16_000]),
                build_h2_frame(0xFF, 0, 0, &vec![0u8; 16_000]),
                build_h2_frame(0xFF, 0, 0, &vec![0u8; 16_000]),
                huge_unknown_chunk,
            ]
            .concat())),
        ],
        vec![],
    );
    let (_sh_tx_fb, sh_rx_fb): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    let conn_fb: Result<H2Connection<MockH2Io>, String> = handshake_h2(mio_fullbuf, &cfg).await;
    serve_h2_connection(
        build_env(srv.clone(), cfg),
        dummy_peers(),
        conn_fb,
        sh_rx_fb,
    )
    .await;
    let mio_woke: MockH2Io = MockH2Io::new(
        vec![
            Poll::Ready(Ok(H2_CLIENT_PREFACE.to_vec())),
            Poll::Ready(Ok(build_h2_frame(H2_FRAME_SETTINGS, 0, 0, &[]))),
            Poll::Ready(Ok(build_h2_frame(H2_FRAME_PING, 0, 0, &[9; 8]))),
            Poll::Ready(Ok(vec![])),
        ],
        vec![
            Poll::Pending,
            Poll::Ready(Ok(100)),
            Poll::Pending,
            Poll::Ready(Ok(100)),
        ],
    );
    let (_sh_tx_wk, sh_rx_wk): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    let conn_wk: H2Connection<MockH2Io> = handshake_h2(mio_woke, &cfg).await.unwrap();
    conn_wk.shared.lock().conn_send_waiters.push(waker.clone());
    serve_h2_connection(
        build_env(srv.clone(), cfg),
        dummy_peers(),
        Ok(conn_wk),
        sh_rx_wk,
    )
    .await;
    let mio_woke_post: MockH2Io = MockH2Io::new(
        vec![
            Poll::Ready(Ok(H2_CLIENT_PREFACE.to_vec())),
            Poll::Ready(Ok(build_h2_frame(H2_FRAME_SETTINGS, 0, 0, &[]))),
            Poll::Ready(Ok(build_h2_frame(H2_FRAME_PING, 0, 0, &[7; 8]))),
            Poll::Ready(Ok(vec![])),
        ],
        vec![
            Poll::Ready(Ok(100)),
            Poll::Ready(Ok(100)),
            Poll::Ready(Ok(100)),
        ],
    );
    let (_sh_tx_wp, sh_rx_wp): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    let conn_wp: H2Connection<MockH2Io> = handshake_h2(mio_woke_post, &cfg).await.unwrap();
    conn_wp.shared.lock().conn_send_waiters.push(waker.clone());
    conn_wp.shared.lock().recv_streams.push(H2RecvStreamEntry {
        stream_id: 99,
        body: Vec::new(),
        end_stream: false,
        reset: false,
        recv_window: 1024,
        recv_consumed: 0,
        waker: None,
    });
    serve_h2_connection(
        build_env(srv.clone(), cfg),
        dummy_peers(),
        Ok(conn_wp),
        sh_rx_wp,
    )
    .await;
    let mio_close_pend: MockH2Io = MockH2Io::new(
        vec![
            Poll::Ready(Ok(H2_CLIENT_PREFACE.to_vec())),
            Poll::Ready(Ok([
                build_h2_frame(H2_FRAME_SETTINGS, 0, 0, &[]),
                build_h2_frame(H2_FRAME_GOAWAY, 0, 0, &[0; 8]),
            ]
            .concat())),
            Poll::Ready(Ok(vec![])),
        ],
        vec![Poll::Ready(Ok(100)), Poll::Pending, Poll::Ready(Ok(100))],
    );
    let (_sh_tx_cp, sh_rx_cp): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    let conn_cp: Result<H2Connection<MockH2Io>, String> = handshake_h2(mio_close_pend, &cfg).await;
    serve_h2_connection(
        build_env(srv.clone(), cfg),
        dummy_peers(),
        conn_cp,
        sh_rx_cp,
    )
    .await;
    let mut wire_compact: Vec<u8> = H2_CLIENT_PREFACE.to_vec();
    wire_compact.extend_from_slice(&build_h2_frame(H2_FRAME_SETTINGS, 0, 0, &[]));
    let big_ping_pad: Vec<u8> = vec![0u8; 8000];
    for _ in 0..9 {
        wire_compact.extend_from_slice(&build_h2_frame(0xFF, 0, 0, &big_ping_pad));
    }
    for i in 0..70u32 {
        let sid: u32 = i * 2 + 1;
        let mut h: Vec<u8> = vec![0x82, 0x87];
        encode_hpack_lit_raw(&mut h, ":path", "/fast", false);
        wire_compact.extend_from_slice(&build_h2_frame(
            H2_FRAME_HEADERS,
            H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM,
            sid,
            &h,
        ));
    }
    let mio_compact: MockH2Io = MockH2Io::new(
        wire_compact
            .chunks(1500)
            .map(|c: &[u8]| Poll::Ready(Ok(c.to_vec())))
            .collect(),
        vec![],
    );
    let (_sh_tx_c, sh_rx_c): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    let conn_c: Result<H2Connection<MockH2Io>, String> = handshake_h2(mio_compact, &cfg).await;
    serve_h2_connection(build_env(srv.clone(), cfg), dummy_peers(), conn_c, sh_rx_c).await;
    let mut rerr_io_wire: Vec<u8> = H2_CLIENT_PREFACE.to_vec();
    rerr_io_wire.extend_from_slice(&build_h2_frame(H2_FRAME_SETTINGS, 0, 0, &[]));
    let mio_rerr: MockH2Io = MockH2Io::new(
        vec![
            Poll::Ready(Ok(rerr_io_wire)),
            Poll::Ready(Err(io::Error::other("read-fail"))),
        ],
        vec![],
    );
    let (_sh_tx_re, sh_rx_re): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    let conn_re: Result<H2Connection<MockH2Io>, String> = handshake_h2(mio_rerr, &cfg).await;
    serve_h2_connection(
        build_env(srv.clone(), cfg),
        dummy_peers(),
        conn_re,
        sh_rx_re,
    )
    .await;
    let mut werr_wire: Vec<u8> = H2_CLIENT_PREFACE.to_vec();
    werr_wire.extend_from_slice(&build_h2_frame(H2_FRAME_SETTINGS, 0, 0, &[]));
    werr_wire.extend_from_slice(&build_h2_frame(H2_FRAME_PING, 0, 0, &[0; 8]));
    let mio_werr: MockH2Io = MockH2Io::new(
        vec![Poll::Ready(Ok(werr_wire)), Poll::Pending],
        vec![
            Poll::Ready(Ok(100)),
            Poll::Ready(Err(io::Error::other("write-fail"))),
        ],
    );
    let (_sh_tx_we, sh_rx_we): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    let conn_we: Result<H2Connection<MockH2Io>, String> = handshake_h2(mio_werr, &cfg).await;
    serve_h2_connection(
        build_env(srv.clone(), cfg),
        dummy_peers(),
        conn_we,
        sh_rx_we,
    )
    .await;
    let mut fatal_pend_wire: Vec<u8> = H2_CLIENT_PREFACE.to_vec();
    fatal_pend_wire.extend_from_slice(&build_h2_frame(H2_FRAME_PING, 0, 0, &[0; 8]));
    let mio_fp: MockH2Io = MockH2Io::new(
        vec![Poll::Ready(Ok(fatal_pend_wire)), Poll::Pending],
        vec![Poll::Ready(Ok(100)), Poll::Pending, Poll::Ready(Ok(100))],
    );
    let (_sh_tx_fp, sh_rx_fp): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    let conn_fp: Result<H2Connection<MockH2Io>, String> = handshake_h2(mio_fp, &cfg).await;
    serve_h2_connection(
        build_env(srv.clone(), cfg),
        dummy_peers(),
        conn_fp,
        sh_rx_fp,
    )
    .await;
    let mut pre_werr_wire: Vec<u8> = H2_CLIENT_PREFACE.to_vec();
    pre_werr_wire.extend_from_slice(&build_h2_frame(H2_FRAME_SETTINGS, 0, 0, &[]));
    let mio_pwe: MockH2Io = MockH2Io::new(
        vec![Poll::Ready(Ok(pre_werr_wire))],
        vec![
            Poll::Pending,
            Poll::Ready(Err(io::Error::other("pre-fail"))),
        ],
    );
    let (_sh_tx_pwe, sh_rx_pwe): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    let conn_pwe: Result<H2Connection<MockH2Io>, String> = handshake_h2(mio_pwe, &cfg).await;
    serve_h2_connection(
        build_env(srv.clone(), cfg),
        dummy_peers(),
        conn_pwe,
        sh_rx_pwe,
    )
    .await;
    let ((send_req, cl_driver), srv_task, sh_tx): (
        H2TestClientPair,
        JoinHandle<()>,
        watch::Sender<()>,
    ) = make_h2_client_server(srv.clone(), 65_535).await;
    GATE_ARRIVED.store(0, sync::atomic::Ordering::SeqCst);
    let mut futs: Vec<ResponseFuture> = Vec::new();
    for _ in 0..85usize {
        let mut ready: SendRequest<Bytes> = send_req.clone().ready().await.unwrap();
        let req: http::Request<()> = http::Request::builder()
            .method(http::Method::GET)
            .uri("https://localhost/gated")
            .body(())
            .unwrap();
        let (rf, _): (ResponseFuture, h2::SendStream<Bytes>) =
            ready.send_request(req, true).unwrap();
        futs.push(rf);
    }
    while GATE_ARRIVED.load(sync::atomic::Ordering::SeqCst) < 85 {
        sleep(Duration::from_millis(5)).await;
    }
    let mut ready_bad: SendRequest<Bytes> = send_req.clone().ready().await.unwrap();
    let bad_req: http::Request<()> = http::Request::builder()
        .method(http::Method::GET)
        .uri("https://localhost/fast")
        .header("host", "mismatch.example")
        .body(())
        .unwrap();
    let (rf_bad, _): (ResponseFuture, h2::SendStream<Bytes>) =
        ready_bad.send_request(bad_req, true).unwrap();
    let _: Result<http::Response<h2::RecvStream>, h2::Error> = rf_bad.await;
    GATE_NOTIFY.notify_waiters();
    for rf in futs {
        let r: http::Response<h2::RecvStream> = rf.await.unwrap();
        assert_eq!(r.status(), http::StatusCode::OK);
    }
    let mut ready_after: SendRequest<Bytes> = send_req.clone().ready().await.unwrap();
    let after_req: http::Request<()> = http::Request::builder()
        .method(http::Method::GET)
        .uri("https://localhost/fast")
        .body(())
        .unwrap();
    let (rf_after, _): (ResponseFuture, h2::SendStream<Bytes>) =
        ready_after.send_request(after_req, true).unwrap();
    assert_eq!(rf_after.await.unwrap().status(), http::StatusCode::OK);
    let _: Result<(), watch::error::SendError<()>> = sh_tx.send(());
    drop(send_req);
    let _: bool = srv_task.await.is_ok();
    let _: bool = cl_driver.await.is_ok();
    let (mut cl_max, srv_max): (DuplexStream, DuplexStream) = duplex(512 * 1024);
    let (_max_tx, max_rx): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    let srv_max_clone: Server = srv.clone();
    let max_srv: JoinHandle<()> = spawn(async move {
        let conn: Result<H2Connection<DuplexStream>, String> = handshake_h2(srv_max, &cfg).await;
        serve_h2_connection(build_env(srv_max_clone, cfg), dummy_peers(), conn, max_rx).await;
    });
    GATE_ARRIVED.store(0, sync::atomic::Ordering::SeqCst);
    let mut hdr_gated: Vec<u8> = vec![0x82, 0x87];
    encode_hpack_lit_raw(&mut hdr_gated, ":path", "/gated", false);
    cl_max.write_all(H2_CLIENT_PREFACE).await.unwrap();
    cl_max
        .write_all(&build_h2_frame(H2_FRAME_SETTINGS, 0, 0, &[]))
        .await
        .unwrap();
    for i in 0..=(H2_MAX_CONCURRENT_STREAMS) {
        let sid: u32 = i * 2 + 1;
        cl_max
            .write_all(&build_h2_frame(
                H2_FRAME_HEADERS,
                H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM,
                sid,
                &hdr_gated,
            ))
            .await
            .unwrap();
    }
    cl_max
        .write_all(&build_h2_frame(H2_FRAME_GOAWAY, 0, 0, &[0; 8]))
        .await
        .unwrap();
    let _: Result<(), io::Error> = cl_max.shutdown().await;
    sleep(Duration::from_millis(15)).await;
    GATE_NOTIFY.notify_waiters();
    let mut max_out: Vec<u8> = Vec::new();
    let _: Result<usize, io::Error> = cl_max.read_to_end(&mut max_out).await;
    let _: bool = max_srv.await.is_ok();
    let (mut cl_go, srv_go): (DuplexStream, DuplexStream) = duplex(64 * 1024);
    let (go_tx, go_rx): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    let go_srv: JoinHandle<()> = spawn(async move {
        let conn: Result<H2Connection<DuplexStream>, String> = handshake_h2(srv_go, &cfg).await;
        serve_h2_connection(build_env(srv, cfg), dummy_peers(), conn, go_rx).await;
    });
    cl_go.write_all(H2_CLIENT_PREFACE).await.unwrap();
    cl_go
        .write_all(&build_h2_frame(H2_FRAME_SETTINGS, 0, 0, &[]))
        .await
        .unwrap();
    let mut hdr_slow: Vec<u8> = vec![0x82, 0x87];
    encode_hpack_lit_raw(&mut hdr_slow, ":path", "/slow", false);
    cl_go
        .write_all(&build_h2_frame(
            H2_FRAME_HEADERS,
            H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM,
            1,
            &hdr_slow,
        ))
        .await
        .unwrap();
    sleep(Duration::from_millis(5)).await;
    let _: Result<(), watch::error::SendError<()>> = go_tx.send(());
    sleep(Duration::from_millis(5)).await;
    cl_go
        .write_all(&build_h2_frame(
            H2_FRAME_HEADERS,
            H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM,
            3,
            &hdr_slow,
        ))
        .await
        .unwrap();
    let _: Result<(), io::Error> = cl_go.shutdown().await;
    let mut drain_go: Vec<u8> = Vec::new();
    let _: Result<usize, io::Error> = cl_go.read_to_end(&mut drain_go).await;
    let _: bool = go_srv.await.is_ok();
}

#[test]
fn h2_conn_cell_ownership_and_fast_templates_cover_all_paths() {
    let cell: Arc<H2ConnCell> = Arc::new(H2ConnCell::new(H2ConnShared::new(65_536)));
    {
        let mut owner: H2ConnOwnerGuard<'_> = cell.acquire_owner();
        owner.get_mut().out_buf.clear();
        {
            let guard: H2ConnLockGuard<'_> = cell.lock();
            assert!(!guard.closed);
        }
        let cell_bg: Arc<H2ConnCell> = Arc::clone(&cell);
        let started: Arc<AtomicBool> = Arc::new(AtomicBool::new(false));
        let started_bg: Arc<AtomicBool> = Arc::clone(&started);
        let handle: thread::JoinHandle<()> = thread::spawn(move || {
            started_bg.store(true, sync::atomic::Ordering::Release);
            let _bg_owner: H2ConnOwnerGuard<'_> = cell_bg.acquire_owner();
        });
        while !started.load(sync::atomic::Ordering::Acquire) {
            thread::yield_now();
        }
        thread::sleep(Duration::from_millis(5));
        drop(owner);
        handle.join().unwrap();
    }
    {
        let _owner2: H2ConnOwnerGuard<'_> = cell.acquire_owner();
        let cell_bg2: Arc<H2ConnCell> = Arc::clone(&cell);
        let started2: Arc<AtomicBool> = Arc::new(AtomicBool::new(false));
        let started_bg2: Arc<AtomicBool> = Arc::clone(&started2);
        let handle2: thread::JoinHandle<()> = thread::spawn(move || {
            started_bg2.store(true, sync::atomic::Ordering::Release);
            let mut g: H2ConnLockGuard<'_> = cell_bg2.lock();
            g.out_buf.push(0xAA);
        });
        while !started2.load(sync::atomic::Ordering::Acquire) {
            thread::yield_now();
        }
        thread::sleep(Duration::from_millis(5));
        drop(_owner2);
        handle2.join().unwrap();
        assert_eq!(cell.lock().out_buf.last().copied(), Some(0xAA));
    }
    let mut r_empty: Response = Response::default();
    assert_eq!(
        match_fast_h2_200_ct(&r_empty, false),
        Some((HPACK_FIELD_CT_HTML_UTF8, H2_STATIC_200_ZERO_HTML))
    );
    assert!(match_fast_h2_200_ct(&r_empty, true).is_none());
    r_empty.set_status_code(404);
    assert!(match_fast_h2_200_ct(&r_empty, false).is_none());
    for (ct, expected) in [
        (
            "text/html; charset=utf-8",
            (HPACK_FIELD_CT_HTML_UTF8, H2_STATIC_200_ZERO_HTML),
        ),
        (
            "text/plain",
            (HPACK_FIELD_CT_PLAIN, H2_STATIC_200_ZERO_PLAIN),
        ),
        (
            "text/plain;charset=utf-8",
            (HPACK_FIELD_CT_PLAIN_UTF8, H2_STATIC_200_ZERO_PLAIN_UTF8),
        ),
        (
            "application/json",
            (HPACK_FIELD_CT_JSON, H2_STATIC_200_ZERO_JSON),
        ),
    ] {
        let mut resp: Response = Response::default();
        resp.set_header(CONTENT_TYPE, ct);
        assert_eq!(match_fast_h2_200_ct(&resp, false), Some(expected));
    }
    let mut resp_other_ct: Response = Response::default();
    resp_other_ct.set_header(CONTENT_TYPE, "application/xml");
    assert!(match_fast_h2_200_ct(&resp_other_ct, false).is_none());
    let mut resp_other_hdr: Response = Response::default();
    resp_other_hdr.set_header("x-other-hdr", "1");
    assert!(match_fast_h2_200_ct(&resp_other_hdr, false).is_none());
    let mut resp_two_hdr: Response = Response::default();
    resp_two_hdr.set_header(CONTENT_TYPE, "text/plain");
    resp_two_hdr.set_header("x-second", "2");
    assert!(match_fast_h2_200_ct(&resp_two_hdr, false).is_none());
    let mut resp_multi_ct: Response = Response::default();
    resp_multi_ct.add_header(CONTENT_TYPE, "text/plain");
    resp_multi_ct.add_header(CONTENT_TYPE, "application/json");
    assert!(match_fast_h2_200_ct(&resp_multi_ct, false).is_none());
    let mut resp_bad_len: Response = Response::default();
    resp_bad_len.set_header("x-12-char-nm", "val");
    assert!(match_fast_h2_200_ct(&resp_bad_len, false).is_none());
    let fast_cell: Arc<H2ConnCell> = Arc::new(H2ConnCell::new(H2ConnShared::new(65_536)));
    fn make_state(cell: &Arc<H2ConnCell>, is_head: bool) -> H2DirectState {
        H2DirectState {
            conn: Arc::clone(cell),
            stream_id: 1,
            pending_head: Vec::new(),
            pending_body: Vec::new(),
            pending_body_offset: 0,
            hpack_scratch: Vec::new(),
            head_sent: false,
            suppress_body: is_head,
            is_head,
            announced_len: None,
            body_len: 0,
            finished: false,
            failed: false,
            direct_inflight: false,
            registered_send: false,
        }
    }
    let mut st_zero: H2DirectState = make_state(&fast_cell, false);
    assert_eq!(
        st_zero.try_emit_fast_200_frames(
            0,
            &[],
            HPACK_FIELD_CT_JSON,
            Some(H2_STATIC_200_ZERO_JSON),
            &[],
        ),
        Some(0)
    );
    let mut st_head: H2DirectState = make_state(&fast_cell, true);
    assert_eq!(
        st_head.try_emit_fast_200_frames(4, b"4", HPACK_FIELD_CT_PLAIN, None, b"abcd"),
        Some(4)
    );
    let mut st_partial: H2DirectState = make_state(&fast_cell, false);
    assert!(
        st_partial
            .try_emit_fast_200_frames(5, b"5", HPACK_FIELD_CT_HTML_UTF8, None, b"hi")
            .is_none()
    );
    fast_cell.lock().peer_max_frame_size = 2;
    let mut st_big: H2DirectState = make_state(&fast_cell, false);
    assert!(
        st_big
            .try_emit_fast_200_frames(4, b"4", HPACK_FIELD_CT_HTML_UTF8, None, b"abcd")
            .is_none()
    );
    fast_cell.lock().peer_max_frame_size = 16_384;
    fast_cell.lock().conn_send_window = 2;
    assert!(
        st_big
            .try_emit_fast_200_frames(4, b"4", HPACK_FIELD_CT_HTML_UTF8, None, b"abcd")
            .is_none()
    );
    fast_cell.lock().conn_send_window = 65_535;
    fast_cell.lock().peer_initial_window_size = 2;
    assert!(
        st_big
            .try_emit_fast_200_frames(4, b"4", HPACK_FIELD_CT_HTML_UTF8, None, b"abcd")
            .is_none()
    );
    fast_cell.lock().peer_initial_window_size = 65_535;
    {
        let mut g: H2ConnLockGuard<'_> = fast_cell.lock();
        g.out_buf = vec![0u8; H2_MAX_SEND_BUFFER_SIZE];
        g.out_pos = 0;
    }
    assert!(
        st_big
            .try_emit_fast_200_frames(4, b"4", HPACK_FIELD_CT_HTML_UTF8, None, b"abcd")
            .is_none()
    );
    fast_cell.lock().out_buf.clear();
    fast_cell.lock().closed = true;
    assert!(
        st_big
            .try_emit_fast_200_frames(0, b"0", HPACK_FIELD_CT_HTML_UTF8, None, b"")
            .is_none()
    );
    let mut body_nonempty: Vec<u8> = b"ab".to_vec();
    let mut src_extra: Vec<u8> = b"cd".to_vec();
    assert!(drain_h2_body_bytes(1024, Some(4), &mut body_nonempty, &mut src_extra).is_ok());
    assert_eq!(body_nonempty, b"abcd");
    assert!(src_extra.is_empty());
    let mut hpack_tbl: HpackDynamicTable = HpackDynamicTable::new(4096);
    let mut hpack_len_blk: Vec<u8> = vec![0x82, 0x87, 0x84];
    encode_hpack_lit_raw(&mut hpack_len_blk, ":authority", "example.com", false);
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
        encode_hpack_lit_raw(&mut hpack_len_blk, probe, "1", false);
    }
    let mut hpack_req: Request = Request::default();
    let mut hpack_target: String = String::new();
    let mut hpack_pool: Vec<(String, VecDeque<String>)> = Vec::new();
    let mut hpack_auth: String = String::new();
    let _: H2DecodedRequestMeta = decode_hpack_request(
        &hpack_len_blk,
        &RequestConfig::low_security(),
        65_536,
        &mut hpack_tbl,
        (&mut hpack_req, &mut hpack_target, &mut hpack_pool),
        &mut hpack_auth,
    )
    .unwrap();
    assert_eq!(hpack_req.get_headers().len(), 8);
    for forbidden in [UPGRADE, KEEP_ALIVE, PROXY_CONNECTION, TRANSFER_ENCODING] {
        let mut bad_hpack: Vec<u8> = vec![0x82, 0x87, 0x84];
        encode_hpack_lit_raw(&mut bad_hpack, ":authority", "example.com", false);
        encode_hpack_lit_raw(&mut bad_hpack, forbidden, "1", false);
        assert!(
            decode_hpack_request(
                &bad_hpack,
                &RequestConfig::low_security(),
                65_536,
                &mut hpack_tbl,
                (&mut hpack_req, &mut hpack_target, &mut hpack_pool),
                &mut hpack_auth,
            )
            .is_err()
        );
    }
    let mut st_reinit: H2DirectState = make_state(&fast_cell, false);
    st_reinit.pending_head.push(1);
    st_reinit.pending_body.push(2);
    st_reinit.hpack_scratch.push(3);
    st_reinit.reinit(&fast_cell, 3, false);
    assert!(st_reinit.pending_head.is_empty());
    assert!(st_reinit.pending_body.is_empty());
    assert!(st_reinit.hpack_scratch.is_empty());
    st_reinit.pending_head.push(1);
    st_reinit.pending_body.push(2);
    st_reinit.hpack_scratch.push(3);
    st_reinit.finished = true;
    st_reinit.release();
    assert!(st_reinit.pending_head.is_empty());
    assert!(st_reinit.pending_body.is_empty());
    assert!(st_reinit.hpack_scratch.is_empty());
    let waker: Waker = Waker::noop().clone();
    let mut cx: task::Context<'_> = task::Context::from_waker(&waker);
    let peers: StreamPeers = dummy_peers();
    let open_cell: Arc<H2ConnCell> = Arc::new(H2ConnCell::new(H2ConnShared::new(65_536)));
    fn make_tr(
        peers: StreamPeers,
        cell: &Arc<H2ConnCell>,
        sid: u32,
        is_head: bool,
    ) -> H2DirectTransport {
        H2DirectTransport::new(
            peers,
            H2DirectState {
                conn: Arc::clone(cell),
                stream_id: sid,
                pending_head: Vec::new(),
                pending_body: Vec::new(),
                pending_body_offset: 0,
                hpack_scratch: Vec::new(),
                head_sent: false,
                suppress_body: is_head,
                is_head,
                announced_len: None,
                body_len: 0,
                finished: false,
                failed: false,
                direct_inflight: false,
                registered_send: false,
            },
        )
    }
    let mut tr_zero: H2DirectTransport = make_tr(peers, &open_cell, 1, false);
    let mut resp_zero: Response = Response::default();
    assert!(matches!(
        Pin::new(&mut tr_zero).poll_write_response(&mut cx, &mut resp_zero, false),
        Some(Poll::Ready(Ok(())))
    ));
    let mut tr_head_call: H2DirectTransport = make_tr(peers, &open_cell, 3, true);
    let mut resp_head_call: Response = Response::default();
    resp_head_call.set_body(b"ignored".as_slice());
    assert!(matches!(
        Pin::new(&mut tr_head_call).poll_write_response(&mut cx, &mut resp_head_call, true),
        Some(Poll::Ready(Ok(())))
    ));
    let mut tr_grpc_wire: H2DirectTransport = make_tr(peers, &open_cell, 5, false);
    let grpc_wire: Vec<u8> = [
        FAST_PROTOCOL_H2_GRPC_PREFIX,
        b"0",
        FAST_PROTOCOL_GRPC_SUFFIX,
    ]
    .concat();
    assert!(try_parse_fast_h2_200_wire(&grpc_wire).is_some());
    assert!(matches!(
        Pin::new(&mut tr_grpc_wire).poll_write(&mut cx, &grpc_wire),
        Poll::Ready(Ok(n)) if n == grpc_wire.len()
    ));
    let mut tr_html_zero_wire: H2DirectTransport = make_tr(peers, &open_cell, 7, false);
    let html_zero_wire: Vec<u8> = [
        FAST_PROTOCOL_H2_200_PREFIX,
        b"0",
        FAST_PROTOCOL_DEFAULT_SUFFIX,
    ]
    .concat();
    assert!(try_parse_fast_h2_200_wire(&html_zero_wire).is_some());
    assert!(matches!(
        Pin::new(&mut tr_html_zero_wire).poll_write(&mut cx, &html_zero_wire),
        Poll::Ready(Ok(n)) if n == html_zero_wire.len()
    ));
    let mut tr_partial_wire: H2DirectTransport = make_tr(peers, &open_cell, 11, false);
    let partial_wire: Vec<u8> = [
        FAST_PROTOCOL_H2_200_PREFIX,
        b"5",
        FAST_PROTOCOL_DEFAULT_SUFFIX,
        b"hi",
    ]
    .concat();
    assert!(try_parse_fast_h2_200_wire(&partial_wire).is_some());
    assert!(matches!(
        Pin::new(&mut tr_partial_wire).poll_write(&mut cx, &partial_wire),
        Poll::Ready(Ok(n)) if n == partial_wire.len()
    ));
    let closed_cell: Arc<H2ConnCell> = Arc::new(H2ConnCell::new(H2ConnShared::new(65_536)));
    closed_cell.lock().closed = true;
    let mut tr_closed_wire: H2DirectTransport = make_tr(peers, &closed_cell, 9, false);
    let html_wire: Vec<u8> = [
        FAST_PROTOCOL_H2_200_PREFIX,
        b"2",
        FAST_PROTOCOL_DEFAULT_SUFFIX,
        b"ok",
    ]
    .concat();
    assert!(try_parse_fast_h2_200_wire(&html_wire).is_some());
    assert!(matches!(
        Pin::new(&mut tr_closed_wire).poll_write(&mut cx, &html_wire),
        Poll::Ready(Err(_))
    ));
}

#[tokio::test]
async fn h2_direct_slot_async_panic_slow_finish_and_post_overflow() {
    let cfg: RequestConfig = RequestConfig::default();
    let mut srv: Server = Server::default();
    srv.route::<DeferredPanicH2Route>("/dpanic");
    srv.route::<DeferredSilentH2Route>("/dsilent");
    srv.route::<SilentH2Route>("/silent");
    srv.route::<GatedH2Route>("/gated");
    let env: ConnectionEnv = build_env(srv.clone(), cfg);
    let mut cache: [Option<Box<H2ReusableSlot>>; H2_CONN_CACHED_SLOTS] =
        [const { None }; H2_CONN_CACHED_SLOTS];
    let mut cache_len: usize = 0;
    let empty_slot: Box<H2ReusableSlot> = take_h2_slot(&mut cache, &mut cache_len);
    let cleaned_empty: Box<H2ReusableSlot> =
        h2_finish_slow_or_panic(&env.shared, empty_slot, None).await;
    recycle_h2_slot(cleaned_empty);
    let mut wire: Vec<u8> = Vec::new();
    wire.extend_from_slice(H2_CLIENT_PREFACE);
    wire.extend_from_slice(&build_h2_frame(H2_FRAME_SETTINGS, 0, 0, &[]));
    let mut hdr_dp: Vec<u8> = vec![0x82, 0x87];
    encode_hpack_lit_raw(&mut hdr_dp, ":path", "/dpanic", false);
    wire.extend_from_slice(&build_h2_frame(
        H2_FRAME_HEADERS,
        H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM,
        1,
        &hdr_dp,
    ));
    let mut hdr_ds: Vec<u8> = vec![0x82, 0x87];
    encode_hpack_lit_raw(&mut hdr_ds, ":path", "/dsilent", false);
    wire.extend_from_slice(&build_h2_frame(
        H2_FRAME_HEADERS,
        H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM,
        3,
        &hdr_ds,
    ));
    let mut hdr_gated: Vec<u8> = vec![0x82, 0x87];
    encode_hpack_lit_raw(&mut hdr_gated, ":path", "/gated", false);
    for idx in 0..16u32 {
        wire.extend_from_slice(&build_h2_frame(
            H2_FRAME_HEADERS,
            H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM,
            5 + idx * 2,
            &hdr_gated,
        ));
    }
    let mut hdr_post_silent: Vec<u8> = vec![0x83, 0x87];
    encode_hpack_lit_raw(&mut hdr_post_silent, ":path", "/silent", false);
    wire.extend_from_slice(&build_h2_frame(
        H2_FRAME_HEADERS,
        H2_FLAG_END_HEADERS,
        37,
        &hdr_post_silent,
    ));
    wire.extend_from_slice(&build_h2_frame(
        H2_FRAME_DATA,
        H2_FLAG_END_STREAM,
        37,
        b"hi",
    ));
    let (mut client_io, server_io): (DuplexStream, DuplexStream) = duplex(512 * 1024);
    let (_sh_tx, sh_rx): (watch::Sender<()>, watch::Receiver<()>) = watch::channel(());
    let srv_task: JoinHandle<()> = spawn(async move {
        let conn: Result<H2Connection<DuplexStream>, String> = handshake_h2(server_io, &cfg).await;
        serve_h2_connection(build_env(srv, cfg), dummy_peers(), conn, sh_rx).await;
    });
    client_io.write_all(&wire).await.unwrap();
    let _: Result<(), io::Error> = client_io.shutdown().await;
    sleep(Duration::from_millis(25)).await;
    GATE_NOTIFY.notify_waiters();
    let mut out: Vec<u8> = Vec::new();
    let _: Result<usize, io::Error> = client_io.read_to_end(&mut out).await;
    assert!(srv_task.await.is_ok());
    assert!(!out.is_empty());
}

struct SyncContinueHook;

impl ServerHook for SyncContinueHook {
    fn try_handle_sync(_: &mut Stream, _: &mut Context) -> Option<Status> {
        Some(Status::Continue)
    }

    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    async fn handle(self, _: &mut Stream, _: &mut Context) -> Status {
        Status::Continue
    }
}

struct SyncRejectHook;

impl ServerHook for SyncRejectHook {
    fn try_handle_sync(_: &mut Stream, _: &mut Context) -> Option<Status> {
        Some(Status::Reject)
    }

    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    async fn handle(self, _: &mut Stream, _: &mut Context) -> Status {
        Status::Reject
    }
}

struct AsyncOnlyHook;

impl ServerHook for AsyncOnlyHook {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    async fn handle(self, _: &mut Stream, _: &mut Context) -> Status {
        Status::Continue
    }
}

#[tokio::test]
async fn try_run_protocol_request_sync_full_coverage() {
    let conn_cell: Arc<H2ConnCell> = Arc::new(H2ConnCell::new(H2ConnShared::new(65_536)));
    let mut slot: Option<Stream> = None;
    let stream: &mut Stream = H2StreamGuard::bind_slot(
        &mut slot,
        &conn_cell,
        1,
        dummy_peers(),
        RequestConfig::default(),
        false,
    );
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path("/ok".to_owned());
    let mut s_all_sync: Server = Server::default();
    s_all_sync
        .request_middleware::<SyncContinueHook>()
        .route::<SyncContinueHook>("/ok")
        .response_middleware::<SyncContinueHook>();
    let p_all_sync: CompiledPipeline = CompiledPipeline::from_server(&s_all_sync);
    assert!(
        p_all_sync
            .try_run_protocol_request_sync(stream, &mut ctx, "/ok".to_owned())
            .is_none()
    );
    ctx.get_mut_request().set_path("/miss".to_owned());
    assert!(
        p_all_sync
            .try_run_protocol_request_sync(stream, &mut ctx, "/miss".to_owned())
            .is_none()
    );
    let mut s_req_rej: Server = Server::default();
    s_req_rej.request_middleware::<SyncRejectHook>();
    let p_req_rej: CompiledPipeline = CompiledPipeline::from_server(&s_req_rej);
    assert!(
        p_req_rej
            .try_run_protocol_request_sync(stream, &mut ctx, "/ok".to_owned())
            .is_none()
    );
    let mut s_req_async: Server = Server::default();
    s_req_async.request_middleware::<AsyncOnlyHook>();
    let p_req_async: CompiledPipeline = CompiledPipeline::from_server(&s_req_async);
    assert!(matches!(
        p_req_async.try_run_protocol_request_sync(stream, &mut ctx, "/ok".to_owned()),
        Some((InlinePipelinePhase::RequestMiddleware, 0))
    ));
    let mut s_req_dyn: Server = Server::default();
    let dyn_h: ServerHookHandler = Hook::default_handler();
    s_req_dyn.get_mut_request_middleware().push(dyn_h.clone());
    let p_req_dyn: CompiledPipeline = CompiledPipeline::from_server(&s_req_dyn);
    assert!(matches!(
        p_req_dyn.try_run_protocol_request_sync(stream, &mut ctx, "/ok".to_owned()),
        Some((InlinePipelinePhase::RequestMiddleware, 0))
    ));
    ctx.get_mut_request().set_path("/ok".to_owned());
    let mut s_route_rej: Server = Server::default();
    s_route_rej.route::<SyncRejectHook>("/ok");
    let p_route_rej: CompiledPipeline = CompiledPipeline::from_server(&s_route_rej);
    assert!(
        p_route_rej
            .try_run_protocol_request_sync(stream, &mut ctx, "/ok".to_owned())
            .is_none()
    );
    let mut s_route_async: Server = Server::default();
    s_route_async.route::<AsyncOnlyHook>("/ok");
    let p_route_async: CompiledPipeline = CompiledPipeline::from_server(&s_route_async);
    assert!(matches!(
        p_route_async.try_run_protocol_request_sync(stream, &mut ctx, "/ok".to_owned()),
        Some((InlinePipelinePhase::Route, 0))
    ));
    let mut s_route_dyn: Server = Server::default();
    s_route_dyn
        .get_mut_route_matcher()
        .add("/ok", dyn_h.clone())
        .unwrap();
    let p_route_dyn: CompiledPipeline = CompiledPipeline::from_server(&s_route_dyn);
    assert!(matches!(
        p_route_dyn.try_run_protocol_request_sync(stream, &mut ctx, "/ok".to_owned()),
        Some((InlinePipelinePhase::Route, 0))
    ));
    let mut s_resp_rej: Server = Server::default();
    s_resp_rej.response_middleware::<SyncRejectHook>();
    let p_resp_rej: CompiledPipeline = CompiledPipeline::from_server(&s_resp_rej);
    assert!(
        p_resp_rej
            .try_run_protocol_request_sync(stream, &mut ctx, "/ok".to_owned())
            .is_none()
    );
    let mut s_resp_async: Server = Server::default();
    s_resp_async.response_middleware::<AsyncOnlyHook>();
    let p_resp_async: CompiledPipeline = CompiledPipeline::from_server(&s_resp_async);
    assert!(matches!(
        p_resp_async.try_run_protocol_request_sync(stream, &mut ctx, "/ok".to_owned()),
        Some((InlinePipelinePhase::ResponseMiddleware, 0))
    ));
    let mut s_resp_dyn: Server = Server::default();
    s_resp_dyn.get_mut_response_middleware().push(dyn_h);
    let p_resp_dyn: CompiledPipeline = CompiledPipeline::from_server(&s_resp_dyn);
    assert!(matches!(
        p_resp_dyn.try_run_protocol_request_sync(stream, &mut ctx, "/ok".to_owned()),
        Some((InlinePipelinePhase::ResponseMiddleware, 0))
    ));
}

#[test]
fn hpack_indexed_fast_loop_and_cached_authority_host_paths() {
    let cfg: RequestConfig = RequestConfig::default();
    let mut tbl: HpackDynamicTable = HpackDynamicTable::new(4096);
    let mut req: Request = Request::default();
    let mut target: String = String::new();
    let mut pool: Vec<(String, VecDeque<String>)> = Vec::new();
    let mut last_auth: String = String::new();
    let mut first_blk: Vec<u8> = vec![0x82, 0x87, 0x84];
    encode_hpack_lit_raw(&mut first_blk, ":authority", "localhost", true);
    encode_hpack_lit_raw(&mut first_blk, "host", "localhost", true);
    encode_hpack_lit_raw(&mut first_blk, "x-tag", "alpha", true);
    assert!(
        decode_hpack_request(
            &first_blk,
            &cfg,
            65_536,
            &mut tbl,
            (&mut req, &mut target, &mut pool),
            &mut last_auth,
        )
        .is_ok()
    );
    assert_eq!(last_auth, "localhost");
    let indexed_blk: Vec<u8> = vec![0x82, 0x87, 0x84, 0xC0, 0xBF, 0xBE];
    assert!(
        decode_hpack_request(
            &indexed_blk,
            &cfg,
            65_536,
            &mut tbl,
            (&mut req, &mut target, &mut pool),
            &mut last_auth,
        )
        .is_ok()
    );
    let host_only_cached: Vec<u8> = vec![0x82, 0x87, 0x84, 0xBF];
    assert!(
        decode_hpack_request(
            &host_only_cached,
            &cfg,
            65_536,
            &mut tbl,
            (&mut req, &mut target, &mut pool),
            &mut last_auth,
        )
        .is_ok()
    );
    let mut changed_auth_blk: Vec<u8> = vec![0x82, 0x87, 0x84];
    encode_hpack_lit_raw(&mut changed_auth_blk, ":authority", "example.org", false);
    changed_auth_blk.push(0xBF);
    assert!(
        decode_hpack_request(
            &changed_auth_blk,
            &cfg,
            65_536,
            &mut tbl,
            (&mut req, &mut target, &mut pool),
            &mut last_auth,
        )
        .is_err()
    );
    target.clear();
    target.push_str("/stale");
    let root_after_stale: Vec<u8> = vec![0x87, 0x82, 0x84];
    assert!(
        decode_hpack_request(
            &root_after_stale,
            &cfg,
            65_536,
            &mut tbl,
            (&mut req, &mut target, &mut pool),
            &mut last_auth,
        )
        .is_ok()
    );
    assert_eq!(target, "/");
    let root_same_target: Vec<u8> = vec![0x87, 0x82, 0x84];
    assert!(
        decode_hpack_request(
            &root_same_target,
            &cfg,
            65_536,
            &mut tbl,
            (&mut req, &mut target, &mut pool),
            &mut last_auth,
        )
        .is_ok()
    );
    let root_dup_path: Vec<u8> = vec![0x87, 0x82, 0x84, 0x84];
    assert!(
        decode_hpack_request(
            &root_dup_path,
            &cfg,
            65_536,
            &mut tbl,
            (&mut req, &mut target, &mut pool),
            &mut last_auth,
        )
        .is_err()
    );
    let mut root_after_regular: Vec<u8> = vec![0x87, 0x82];
    encode_hpack_lit_raw(&mut root_after_regular, "x-reg", "1", false);
    root_after_regular.push(0x84);
    assert!(
        decode_hpack_request(
            &root_after_regular,
            &cfg,
            65_536,
            &mut tbl,
            (&mut req, &mut target, &mut pool),
            &mut last_auth,
        )
        .is_err()
    );
    let mut root_after_err: Vec<u8> = vec![0x87, 0x82];
    encode_hpack_lit_raw(&mut root_after_err, ":bad", "1", false);
    root_after_err.push(0x84);
    assert!(
        decode_hpack_request(
            &root_after_err,
            &cfg,
            65_536,
            &mut tbl,
            (&mut req, &mut target, &mut pool),
            &mut last_auth,
        )
        .is_err()
    );
    let root_too_large: Vec<u8> = vec![0x87, 0x82, 0x84];
    assert!(
        decode_hpack_request(
            &root_too_large,
            &cfg,
            100,
            &mut tbl,
            (&mut req, &mut target, &mut pool),
            &mut last_auth,
        )
        .is_err()
    );
    let root_too_large_twice: Vec<u8> = vec![0x87, 0x82, 0x84, 0x84];
    assert!(
        decode_hpack_request(
            &root_too_large_twice,
            &cfg,
            100,
            &mut tbl,
            (&mut req, &mut target, &mut pool),
            &mut last_auth,
        )
        .is_err()
    );
    let mut method_after_regular: Vec<u8> = vec![0x87, 0x84];
    encode_hpack_lit_raw(&mut method_after_regular, "x-reg", "1", false);
    method_after_regular.push(0x82);
    assert!(
        decode_hpack_request(
            &method_after_regular,
            &cfg,
            65_536,
            &mut tbl,
            (&mut req, &mut target, &mut pool),
            &mut last_auth,
        )
        .is_err()
    );
    let conn_wu: Arc<H2ConnCell> = Arc::new(H2ConnCell::new(H2ConnShared::new(65_536)));
    conn_wu.lock().conn_send_waiters.push(Waker::noop().clone());
    assert!(handle_h2_window_update(0, &16u32.to_be_bytes(), 1, &conn_wu).is_ok());
    assert!(conn_wu.lock().conn_send_waiters.is_empty());
}
