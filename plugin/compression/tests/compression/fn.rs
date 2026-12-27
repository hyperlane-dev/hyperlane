use super::*;

fn put_req_header(req: &mut Request, key: &str, value: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(key.to_owned(), dq);
}

#[test]
fn test_compression_request_decompress_and_response_negotiation() {
    let config: CompressionConfig = CompressionConfig::default()
        .with_min_body_bytes(64)
        .with_max_decompressed_bytes(1024);
    let plugin: CompressionPlugin = CompressionPlugin::new(config);
    let raw_payload: Vec<u8> = b"{\"hello\":\"hyperlane-compression-payload\"}".repeat(4);
    let compressed: Vec<u8> = Compress::Gzip.encode(&raw_payload, 4096).into_owned();
    let mut req: Request = Request::default();
    put_req_header(&mut req, CONTENT_ENCODING, "gzip");
    req.set_body(compressed);
    assert_eq!(plugin.decompress_request(&mut req), Ok(true));
    assert_eq!(req.get_body().as_slice(), raw_payload.as_slice());
    assert!(!req.get_headers().contains_key(CONTENT_ENCODING));
    let mut bad_req: Request = Request::default();
    put_req_header(&mut bad_req, CONTENT_ENCODING, "lzma");
    bad_req.set_body(vec![1u8, 2, 3]);
    assert_eq!(
        plugin.decompress_request(&mut bad_req),
        Err(HttpStatus::UnsupportedMediaType)
    );
    let mut ctx: Context = Context::default();
    put_req_header(ctx.get_mut_request(), ACCEPT_ENCODING, "gzip, br");
    ctx.get_mut_response()
        .set_status_code(200)
        .set_header(CONTENT_TYPE, "application/json")
        .set_body(vec![b'a'; 128]);
    assert!(plugin.apply_response_compression(&mut ctx));
    assert_eq!(
        ctx.get_response()
            .get_headers()
            .get(CONTENT_ENCODING)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("br")
    );
    let mut img_ctx: Context = Context::default();
    put_req_header(img_ctx.get_mut_request(), ACCEPT_ENCODING, "gzip");
    img_ctx
        .get_mut_response()
        .set_status_code(200)
        .set_header(CONTENT_TYPE, "image/png")
        .set_body(vec![b'x'; 256]);
    assert!(!plugin.apply_response_compression(&mut img_ctx));
    let huge_raw: Vec<u8> = vec![b'z'; 2048];
    let huge_gz: Vec<u8> = Compress::Gzip.encode(&huge_raw, 4096).into_owned();
    let mut huge_req: Request = Request::default();
    put_req_header(&mut huge_req, CONTENT_ENCODING, "gzip");
    huge_req.set_body(huge_gz);
    assert_eq!(
        plugin.decompress_request(&mut huge_req),
        Err(HttpStatus::PayloadTooLarge)
    );
    let gzip_only: CompressionPlugin = CompressionPlugin::new(
        CompressionConfig::default()
            .with_min_body_bytes(8)
            .with_codecs(false, true, false),
    );
    let mut ae_ctx: Context = Context::default();
    put_req_header(
        ae_ctx.get_mut_request(),
        ACCEPT_ENCODING,
        "gzip, deflate, br",
    );
    ae_ctx
        .get_mut_response()
        .set_status_code(200)
        .set_header(CONTENT_TYPE, "application/json")
        .set_body(vec![b'a'; 32]);
    assert!(gzip_only.apply_response_compression(&mut ae_ctx));
    assert_eq!(
        ae_ctx
            .get_response()
            .get_headers()
            .get(CONTENT_ENCODING)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("gzip")
    );
}

#[test]
fn test_compression_helpers_negotiation_matrix_and_edge_cases() {
    let mut num_buf: MaybeUninit<[u8; USIZE_STACK_BUF_LEN]> = MaybeUninit::uninit();
    assert_eq!(format_usize_stack(0, &mut num_buf), "0");
    assert_eq!(format_usize_stack(9, &mut num_buf), "9");
    assert_eq!(format_usize_stack(42, &mut num_buf), "42");
    assert_eq!(format_usize_stack(1234, &mut num_buf), "1234");
    let valid_gz: Vec<u8> = Compress::Gzip.encode(b"hello world", 1024).into_owned();
    assert!(!gzip_trailer_exceeds_limit(&valid_gz, 0));
    assert!(!gzip_trailer_exceeds_limit(&[0x1f, 0x8b, 0x08], 1));
    let mut bad_id1: Vec<u8> = vec![0u8; 20];
    assert!(!gzip_trailer_exceeds_limit(&bad_id1, 1));
    bad_id1[0] = GZIP_ID1;
    assert!(!gzip_trailer_exceeds_limit(&bad_id1, 1));
    bad_id1[1] = GZIP_ID2;
    assert!(!gzip_trailer_exceeds_limit(&bad_id1, 1));
    assert!(!gzip_trailer_exceeds_limit(&valid_gz, 100));
    assert!(gzip_trailer_exceeds_limit(&valid_gz, 4));
    assert!(status_has_no_body(101));
    assert!(status_has_no_body(204));
    assert!(status_has_no_body(304));
    assert!(!status_has_no_body(200));
    let skip_list: Vec<String> = vec!["image/".to_owned()];
    let idx: MimeFilterIndex = build_mime_filter_index(skip_list);
    assert!(is_mime_excluded_indexed(
        "image/jpeg; q=1",
        &idx.prefixes,
        &idx.first_mask,
        &idx.buckets,
        &idx.app_byte12_mask,
        idx.app_has_short,
        idx.min_len
    ));
    assert!(is_mime_excluded_indexed(
        "image/vnd.long-type-name; charset=binary",
        &idx.prefixes,
        &idx.first_mask,
        &idx.buckets,
        &idx.app_byte12_mask,
        idx.app_has_short,
        idx.min_len
    ));
    assert!(!is_mime_excluded_indexed(
        "img",
        &idx.prefixes,
        &idx.first_mask,
        &idx.buckets,
        &idx.app_byte12_mask,
        idx.app_has_short,
        idx.min_len
    ));
    assert!(!is_mime_excluded_indexed(
        "text/plain",
        &idx.prefixes,
        &idx.first_mask,
        &idx.buckets,
        &idx.app_byte12_mask,
        idx.app_has_short,
        idx.min_len
    ));
    assert!(!is_mime_excluded_indexed(
        "",
        &idx.prefixes,
        &idx.first_mask,
        &idx.buckets,
        &idx.app_byte12_mask,
        idx.app_has_short,
        idx.min_len
    ));
    assert!(has_no_transform("public, NO-TRANSFORM"));
    assert!(has_no_transform(
        "public, max-age=3600, no-transform, private"
    ));
    assert!(!has_no_transform("public"));
    assert!(!has_no_transform("public, max-age=60"));
    assert!(!contains_ascii_icase(b"abc", b""));
    assert!(!contains_ascii_icase(b"ab", b"abcd"));
    assert!(contains_ascii_icase(b"x-GZip-y", b"gzip"));
    assert!(contains_ascii_icase(
        b"br, deflate, zstd, GZip, identity",
        b"gzip"
    ));
    assert!(!contains_ascii_icase(
        b"br, deflate, zstd, get-something, identity",
        b"gzip"
    ));
    assert!(!contains_ascii_icase(b"get-br", b"gzip"));
    assert!(!contains_ascii_icase(b"deflate", b"gzip"));
    let empty_req: Request = Request::default();
    assert_eq!(
        negotiate_response_coding(&empty_req, true, true, true),
        None
    );
    let mut req: Request = Request::default();
    put_req_header(&mut req, ACCEPT_ENCODING, "gzip");
    assert_eq!(
        negotiate_response_coding(&req, true, true, true),
        Some(Compress::Gzip)
    );
    assert_eq!(negotiate_response_coding(&req, true, false, true), None);
    put_req_header(&mut req, ACCEPT_ENCODING, "br");
    assert_eq!(
        negotiate_response_coding(&req, true, true, true),
        Some(Compress::Br)
    );
    assert_eq!(negotiate_response_coding(&req, false, true, true), None);
    put_req_header(&mut req, ACCEPT_ENCODING, "deflate");
    assert_eq!(
        negotiate_response_coding(&req, true, true, true),
        Some(Compress::Deflate)
    );
    assert_eq!(negotiate_response_coding(&req, true, true, false), None);
    put_req_header(&mut req, ACCEPT_ENCODING, "gzip, deflate, br");
    assert_eq!(
        negotiate_response_coding(&req, true, true, true),
        Some(Compress::Br)
    );
    assert_eq!(
        negotiate_response_coding(&req, false, true, true),
        Some(Compress::Gzip)
    );
    assert_eq!(
        negotiate_response_coding(&req, false, false, true),
        Some(Compress::Deflate)
    );
    assert_eq!(negotiate_response_coding(&req, false, false, false), None);
    put_req_header(&mut req, ACCEPT_ENCODING, "gzip, br");
    assert_eq!(
        negotiate_response_coding(&req, true, true, false),
        Some(Compress::Br)
    );
    assert_eq!(
        negotiate_response_coding(&req, false, true, false),
        Some(Compress::Gzip)
    );
    assert_eq!(negotiate_response_coding(&req, false, false, false), None);
    put_req_header(&mut req, ACCEPT_ENCODING, "gzip, deflate");
    assert_eq!(
        negotiate_response_coding(&req, false, true, true),
        Some(Compress::Gzip)
    );
    assert_eq!(
        negotiate_response_coding(&req, false, false, true),
        Some(Compress::Deflate)
    );
    assert_eq!(negotiate_response_coding(&req, false, false, false), None);
    put_req_header(
        &mut req,
        ACCEPT_ENCODING,
        "br;q=1.0, gzip;q=0.5, deflate;q=0.2",
    );
    assert_eq!(
        negotiate_response_coding(&req, true, true, true),
        Some(Compress::Br)
    );
    assert_eq!(
        negotiate_response_coding(&req, false, true, true),
        Some(Compress::Gzip)
    );
    assert_eq!(
        negotiate_response_coding(&req, false, false, true),
        Some(Compress::Deflate)
    );
    assert_eq!(negotiate_response_coding(&req, false, false, false), None);
    put_req_header(&mut req, ACCEPT_ENCODING, "br;q=1.0, deflate;q=0.5");
    assert_eq!(
        negotiate_response_coding(&req, false, true, true),
        Some(Compress::Deflate)
    );
    put_req_header(&mut req, ACCEPT_ENCODING, "br;q=1.0");
    assert_eq!(negotiate_response_coding(&req, false, false, true), None);
    put_req_header(&mut req, ACCEPT_ENCODING, "GZIP;q=0.9");
    assert_eq!(
        negotiate_response_coding(&req, false, true, false),
        Some(Compress::Gzip)
    );
    assert_eq!(negotiate_response_coding(&req, false, false, false), None);
    put_req_header(&mut req, ACCEPT_ENCODING, "DEFLATE;q=0.9");
    assert_eq!(
        negotiate_response_coding(&req, false, false, true),
        Some(Compress::Deflate)
    );
    assert_eq!(negotiate_response_coding(&req, false, false, false), None);
    put_req_header(&mut req, ACCEPT_ENCODING, "identity");
    assert_eq!(negotiate_response_coding(&req, true, true, true), None);
    let mut vary_resp: Response = Response::default();
    ensure_vary_accept_encoding(&mut vary_resp);
    ensure_vary_accept_encoding(&mut vary_resp);
    assert_eq!(vary_resp.get_headers().get(VARY).unwrap().len(), 1);
    let mut vary_origin: Response = Response::default();
    vary_origin.set_header(VARY, "Origin");
    ensure_vary_accept_encoding(&mut vary_origin);
    assert_eq!(vary_origin.get_headers().get(VARY).unwrap().len(), 2);
    let mut vary_star: Response = Response::default();
    vary_star.set_header(VARY, "*");
    ensure_vary_accept_encoding(&mut vary_star);
    assert_eq!(vary_star.get_headers().get(VARY).unwrap().len(), 1);
    let disabled_dec: CompressionPlugin = CompressionPlugin::new(
        CompressionConfig::default()
            .with_decompress_requests(false)
            .with_codecs(false, false, true),
    );
    let mut req_dec: Request = Request::default();
    assert_eq!(disabled_dec.decompress_request(&mut req_dec), Ok(false));
    let mut len_plugin_cfg: CompressionConfig = CompressionConfig::default()
        .with_max_decompressed_bytes(0)
        .with_codecs(false, false, false);
    len_plugin_cfg.set_reject_unknown_encoding(false);
    len_plugin_cfg.set_compress_responses(false);
    let lenient_plugin: CompressionPlugin = CompressionPlugin::new(len_plugin_cfg);
    assert_eq!(lenient_plugin.decompress_request(&mut req_dec), Ok(false));
    req_dec.set_body(vec![1u8, 2]);
    assert_eq!(lenient_plugin.decompress_request(&mut req_dec), Ok(false));
    put_req_header(&mut req_dec, "x-other", "1");
    assert_eq!(lenient_plugin.decompress_request(&mut req_dec), Ok(false));
    put_req_header(&mut req_dec, CONTENT_ENCODING, "   ");
    assert_eq!(lenient_plugin.decompress_request(&mut req_dec), Ok(false));
    put_req_header(&mut req_dec, CONTENT_ENCODING, "identity");
    assert_eq!(lenient_plugin.decompress_request(&mut req_dec), Ok(false));
    put_req_header(&mut req_dec, CONTENT_ENCODING, "lzma");
    assert_eq!(lenient_plugin.decompress_request(&mut req_dec), Ok(false));
    let def_raw: Vec<u8> = b"hyperlane-deflate-payload".repeat(4);
    let def_enc: Vec<u8> = Compress::Deflate.encode(&def_raw, 4096).into_owned();
    put_req_header(&mut req_dec, CONTENT_ENCODING, "deflate");
    put_req_header(&mut req_dec, CONTENT_LENGTH, "10");
    req_dec.set_body(def_enc.clone());
    assert_eq!(lenient_plugin.decompress_request(&mut req_dec), Ok(true));
    let mut empty_cl_req: Request = Request::default();
    put_req_header(&mut empty_cl_req, CONTENT_ENCODING, "deflate");
    let _: Option<VecDeque<String>> = empty_cl_req
        .get_mut_headers()
        .insert(CONTENT_LENGTH.to_owned(), VecDeque::new());
    empty_cl_req.set_body(def_enc.clone());
    assert_eq!(
        lenient_plugin.decompress_request(&mut empty_cl_req),
        Ok(true)
    );
    let small_cap: CompressionPlugin = CompressionPlugin::new(
        CompressionConfig::default()
            .with_max_decompressed_bytes(16)
            .with_min_body_bytes(16),
    );
    let mut over_def_req: Request = Request::default();
    put_req_header(&mut over_def_req, CONTENT_ENCODING, "deflate");
    over_def_req.set_body(def_enc);
    assert_eq!(
        small_cap.decompress_request(&mut over_def_req),
        Err(HttpStatus::PayloadTooLarge)
    );
    let mut ctx: Context = Context::default();
    assert!(!lenient_plugin.apply_response_compression(&mut ctx));
    let no_codecs_plugin: CompressionPlugin =
        CompressionPlugin::new(CompressionConfig::default().with_codecs(false, false, false));
    assert!(!no_codecs_plugin.apply_response_compression(&mut ctx));
    ctx.get_mut_response()
        .set_status_code(204)
        .set_body(vec![b'a'; 64]);
    assert!(!small_cap.apply_response_compression(&mut ctx));
    ctx.get_mut_response()
        .set_status_code(200)
        .set_body(vec![b'a'; 4]);
    assert!(!small_cap.apply_response_compression(&mut ctx));
    ctx.get_mut_response().set_body(vec![b'a'; 64]);
    assert!(!small_cap.apply_response_compression(&mut ctx));
    put_req_header(ctx.get_mut_request(), ACCEPT_ENCODING, "gzip");
    assert!(small_cap.apply_response_compression(&mut ctx));
    assert!(!small_cap.apply_response_compression(&mut ctx));
    let mut cc_ctx: Context = Context::default();
    put_req_header(cc_ctx.get_mut_request(), ACCEPT_ENCODING, "gzip");
    cc_ctx
        .get_mut_response()
        .set_status_code(200)
        .set_header(CACHE_CONTROL, "no-transform")
        .set_body(vec![b'a'; 64]);
    assert!(!small_cap.apply_response_compression(&mut cc_ctx));
    cc_ctx
        .get_mut_response()
        .set_header(CACHE_CONTROL, "public")
        .set_header(VARY, "Origin");
    assert!(small_cap.apply_response_compression(&mut cc_ctx));
    let mut no_skip_cfg: CompressionConfig = CompressionConfig::default().with_min_body_bytes(8);
    no_skip_cfg.set_skip_mime_prefixes(Vec::new());
    let no_skip_plugin: CompressionPlugin = CompressionPlugin::new(no_skip_cfg);
    let mut no_skip_ctx: Context = Context::default();
    put_req_header(no_skip_ctx.get_mut_request(), ACCEPT_ENCODING, "gzip");
    no_skip_ctx
        .get_mut_response()
        .set_status_code(200)
        .set_header(CONTENT_TYPE, "image/png")
        .set_body(vec![b'a'; 32]);
    assert!(no_skip_plugin.apply_response_compression(&mut no_skip_ctx));
}

#[tokio::test]
async fn test_compression_hooks_uninitialized_and_initialized() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let mut stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    let mut ctx: Context = Context::default();
    assert!(CompressionPlugin::get().is_none());
    assert_eq!(
        CompressionRequestHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let req_uninit: CompressionRequestHook =
        CompressionRequestHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        req_uninit.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let resp_uninit: CompressionResponseHook =
        CompressionResponseHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        resp_uninit.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let _: &CompressionPlugin = CompressionPlugin::init(
        CompressionConfig::default()
            .with_min_body_bytes(8)
            .with_max_decompressed_bytes(32),
    );
    let mut ok_ctx: Context = Context::default();
    put_req_header(ok_ctx.get_mut_request(), ACCEPT_ENCODING, "gzip");
    ok_ctx
        .get_mut_response()
        .set_status_code(200)
        .set_body(vec![b'a'; 32]);
    assert_eq!(
        CompressionRequestHook::try_handle_sync(&mut stream, &mut ok_ctx),
        Some(Status::Continue)
    );
    let req_ok: CompressionRequestHook =
        CompressionRequestHook::new(&mut stream, &mut ok_ctx).await;
    assert_eq!(
        req_ok.handle(&mut stream, &mut ok_ctx).await,
        Status::Continue
    );
    let resp_ok: CompressionResponseHook =
        CompressionResponseHook::new(&mut stream, &mut ok_ctx).await;
    assert_eq!(
        resp_ok.handle(&mut stream, &mut ok_ctx).await,
        Status::Continue
    );
    let mut bad_enc_ctx: Context = Context::default();
    put_req_header(bad_enc_ctx.get_mut_request(), CONTENT_ENCODING, "lzma");
    bad_enc_ctx.get_mut_request().set_body(vec![1u8, 2, 3]);
    assert_eq!(
        CompressionRequestHook::try_handle_sync(&mut stream, &mut bad_enc_ctx),
        None
    );
    let req_stashed_415: CompressionRequestHook =
        CompressionRequestHook::new(&mut stream, &mut bad_enc_ctx).await;
    assert_eq!(
        req_stashed_415.handle(&mut stream, &mut bad_enc_ctx).await,
        Status::Reject
    );
    bad_enc_ctx.set_attribute("unrelated", "1".to_owned());
    let req_direct_415: CompressionRequestHook =
        CompressionRequestHook::new(&mut stream, &mut bad_enc_ctx).await;
    assert_eq!(
        req_direct_415.handle(&mut stream, &mut bad_enc_ctx).await,
        Status::Reject
    );
    let huge_gz: Vec<u8> = Compress::Gzip.encode(&[b'z'; 128], 1024).into_owned();
    let mut big_ctx: Context = Context::default();
    put_req_header(big_ctx.get_mut_request(), CONTENT_ENCODING, "gzip");
    big_ctx.get_mut_request().set_body(huge_gz);
    assert_eq!(
        CompressionRequestHook::try_handle_sync(&mut stream, &mut big_ctx),
        None
    );
    let req_stashed_413: CompressionRequestHook =
        CompressionRequestHook::new(&mut stream, &mut big_ctx).await;
    assert_eq!(
        req_stashed_413.handle(&mut stream, &mut big_ctx).await,
        Status::Reject
    );
    let _: Option<ArcAnySendSync> = big_ctx.get_mut_attributes().insert(
        ATTR_COMPRESSION_REJECT_MAP_KEY.to_owned(),
        Arc::new("wrong-type".to_owned()),
    );
    let req_direct_413: CompressionRequestHook =
        CompressionRequestHook::new(&mut stream, &mut big_ctx).await;
    assert_eq!(
        req_direct_413.handle(&mut stream, &mut big_ctx).await,
        Status::Reject
    );
    drop(stream);
    drop(client);
    drop(listener);
}

#[test]
fn test_compression_single_and_multi_header_fast_paths() {
    let plugin: CompressionPlugin =
        CompressionPlugin::new(CompressionConfig::default().with_min_body_bytes(4));
    let mut ctx_single_ce: Context = Context::default();
    put_req_header(ctx_single_ce.get_mut_request(), ACCEPT_ENCODING, "gzip");
    ctx_single_ce
        .get_mut_response()
        .set_status_code(200)
        .set_header(CONTENT_ENCODING, "gzip")
        .set_body(b"hello world");
    assert!(!plugin.apply_response_compression(&mut ctx_single_ce));
    let mut ctx_single_cc: Context = Context::default();
    put_req_header(ctx_single_cc.get_mut_request(), ACCEPT_ENCODING, "gzip");
    ctx_single_cc
        .get_mut_response()
        .set_status_code(200)
        .set_header(CACHE_CONTROL, "no-transform")
        .set_body(b"hello world");
    assert!(!plugin.apply_response_compression(&mut ctx_single_cc));
    let mut ctx_single_cc_ok: Context = Context::default();
    put_req_header(ctx_single_cc_ok.get_mut_request(), ACCEPT_ENCODING, "gzip");
    ctx_single_cc_ok
        .get_mut_response()
        .set_status_code(200)
        .set_header(CACHE_CONTROL, "public")
        .set_body(b"hello world");
    assert!(plugin.apply_response_compression(&mut ctx_single_cc_ok));
    let mut ctx_single_vary: Context = Context::default();
    put_req_header(ctx_single_vary.get_mut_request(), ACCEPT_ENCODING, "gzip");
    ctx_single_vary
        .get_mut_response()
        .set_status_code(200)
        .set_header(VARY, "Origin")
        .set_body(b"hello world");
    assert!(plugin.apply_response_compression(&mut ctx_single_vary));
    let mut ctx_multi_ce: Context = Context::default();
    put_req_header(ctx_multi_ce.get_mut_request(), ACCEPT_ENCODING, "gzip");
    put_req_header(ctx_multi_ce.get_mut_request(), "x-extra", "1");
    ctx_multi_ce
        .get_mut_response()
        .set_status_code(200)
        .set_header(CONTENT_ENCODING, "gzip")
        .set_header(CONTENT_TYPE, "text/plain")
        .set_body(b"hello world");
    assert!(!plugin.apply_response_compression(&mut ctx_multi_ce));
    let mut ctx_multi_cc: Context = Context::default();
    put_req_header(ctx_multi_cc.get_mut_request(), ACCEPT_ENCODING, "gzip");
    put_req_header(ctx_multi_cc.get_mut_request(), "x-extra", "1");
    ctx_multi_cc
        .get_mut_response()
        .set_status_code(200)
        .set_header(CACHE_CONTROL, "no-transform")
        .set_header(CONTENT_TYPE, "text/plain")
        .set_body(b"hello world");
    assert!(!plugin.apply_response_compression(&mut ctx_multi_cc));
    let mut ctx_multi_ct_skip: Context = Context::default();
    put_req_header(ctx_multi_ct_skip.get_mut_request(), ACCEPT_ENCODING, "gzip");
    put_req_header(ctx_multi_ct_skip.get_mut_request(), "x-extra", "1");
    ctx_multi_ct_skip
        .get_mut_response()
        .set_status_code(200)
        .set_header(CONTENT_TYPE, "image/png")
        .set_header("x-extra", "1")
        .set_body(b"hello world");
    assert!(!plugin.apply_response_compression(&mut ctx_multi_ct_skip));
    let mut ctx_multi_ok: Context = Context::default();
    put_req_header(ctx_multi_ok.get_mut_request(), ACCEPT_ENCODING, "gzip");
    put_req_header(ctx_multi_ok.get_mut_request(), "x-extra", "1");
    ctx_multi_ok
        .get_mut_response()
        .set_status_code(200)
        .set_header(CONTENT_TYPE, "application/xzip")
        .set_header("x-extra", "1")
        .set_body(b"hello world");
    assert!(plugin.apply_response_compression(&mut ctx_multi_ok));
    let mut ctx_no_skip: Context = Context::default();
    put_req_header(ctx_no_skip.get_mut_request(), "x-only", "1");
    ctx_no_skip
        .get_mut_response()
        .set_status_code(200)
        .set_header(CONTENT_TYPE, "image/png")
        .set_body(b"hello world");
    let mut no_skip_cfg: CompressionConfig = CompressionConfig::default().with_min_body_bytes(4);
    no_skip_cfg.set_skip_mime_prefixes(Vec::new());
    let no_skip_plugin: CompressionPlugin = CompressionPlugin::new(no_skip_cfg);
    assert!(!no_skip_plugin.apply_response_compression(&mut ctx_no_skip));
    put_req_header(ctx_no_skip.get_mut_request(), ACCEPT_ENCODING, "gzip");
    ctx_no_skip.get_mut_response().set_header("x-other", "1");
    assert!(no_skip_plugin.apply_response_compression(&mut ctx_no_skip));
}

#[test]
fn test_wave14_branch_coverage() {
    let mut small_other: Context = Context::default();
    small_other.set_attribute("other_key", 1u8);
    assert!(take_compression_reject(&mut small_other).is_none());
    let mut ctx_slot: Context = Context::default();
    stash_compression_reject(&mut ctx_slot, HttpStatus::UnsupportedMediaType);
    stash_compression_reject(&mut ctx_slot, HttpStatus::PayloadTooLarge);
    assert_eq!(
        take_compression_reject(&mut ctx_slot),
        Some(HttpStatus::PayloadTooLarge)
    );
    assert!(take_compression_reject(&mut ctx_slot).is_none());
    let shared_slot: ArcAnySendSync = Arc::clone(
        ctx_slot
            .get_attributes()
            .get(ATTR_COMPRESSION_REJECT_MAP_KEY)
            .unwrap(),
    );
    assert!(take_compression_reject(&mut ctx_slot).is_none());
    stash_compression_reject(&mut ctx_slot, HttpStatus::UnsupportedMediaType);
    drop(shared_slot);
    assert_eq!(
        take_compression_reject(&mut ctx_slot),
        Some(HttpStatus::UnsupportedMediaType)
    );
    ctx_slot
        .get_mut_attributes()
        .insert(ATTR_COMPRESSION_REJECT_MAP_KEY.to_owned(), Arc::new(1u8));
    stash_compression_reject(&mut ctx_slot, HttpStatus::PayloadTooLarge);
    assert_eq!(
        take_compression_reject(&mut ctx_slot),
        Some(HttpStatus::PayloadTooLarge)
    );
    let mut large_ctx: Context = Context::default();
    for i in 0..20usize {
        large_ctx.set_attribute(format!("k_{i}"), i);
    }
    assert!(take_compression_reject(&mut large_ctx).is_none());
    stash_compression_reject(&mut large_ctx, HttpStatus::PayloadTooLarge);
    assert_eq!(
        take_compression_reject(&mut large_ctx),
        Some(HttpStatus::PayloadTooLarge)
    );
    let mut large_req: Request = Request::default();
    for i in 0..20usize {
        put_req_header(&mut large_req, &format!("x-h-{i}"), "1");
    }
    assert!(find_request_header_back(large_req.get_headers(), ACCEPT_ENCODING).is_none());
    put_req_header(&mut large_req, ACCEPT_ENCODING, "gzip");
    assert_eq!(
        find_request_header_back(large_req.get_headers(), ACCEPT_ENCODING),
        Some("gzip")
    );
    let mut large_vary_resp: Response = Response::default();
    for i in 0..20usize {
        large_vary_resp.set_header(format!("x-r-{i}"), "1");
    }
    large_vary_resp.set_header(VARY, "Origin, User-Agent");
    ensure_vary_accept_encoding(&mut large_vary_resp);
    assert_eq!(
        large_vary_resp.get_headers().get(VARY).map(VecDeque::len),
        Some(2)
    );
    let plugin: CompressionPlugin =
        CompressionPlugin::new(CompressionConfig::default().with_min_body_bytes(4));
    let make_large_resp_ctx: fn() -> Context = || -> Context {
        let mut c: Context = Context::default();
        put_req_header(c.get_mut_request(), ACCEPT_ENCODING, "gzip");
        let r: &mut Response = c.get_mut_response();
        r.set_status_code(200).set_body(b"hello world");
        for i in 0..20usize {
            r.set_header(format!("x-lr-{i}"), "1");
        }
        c
    };
    let mut c_ce: Context = make_large_resp_ctx();
    c_ce.get_mut_response().set_header(CONTENT_ENCODING, "br");
    assert!(!plugin.apply_response_compression(&mut c_ce));
    let mut c_cc: Context = make_large_resp_ctx();
    c_cc.get_mut_response()
        .set_header(CACHE_CONTROL, "no-transform");
    assert!(!plugin.apply_response_compression(&mut c_cc));
    let mut c_cc_ok: Context = make_large_resp_ctx();
    c_cc_ok
        .get_mut_response()
        .set_header(CACHE_CONTROL, "public");
    assert!(plugin.apply_response_compression(&mut c_cc_ok));
    let mut c_ct_skip: Context = make_large_resp_ctx();
    c_ct_skip
        .get_mut_response()
        .set_header(CONTENT_TYPE, "image/png");
    assert!(!plugin.apply_response_compression(&mut c_ct_skip));
    let mut c_ct_ok: Context = make_large_resp_ctx();
    c_ct_ok
        .get_mut_response()
        .set_header(CONTENT_TYPE, "text/plain");
    assert!(plugin.apply_response_compression(&mut c_ct_ok));
    let mut no_skip_cfg: CompressionConfig = CompressionConfig::default().with_min_body_bytes(4);
    no_skip_cfg.set_skip_mime_prefixes(Vec::new());
    let no_skip_plugin: CompressionPlugin = CompressionPlugin::new(no_skip_cfg);
    let mut c_no_skip: Context = make_large_resp_ctx();
    c_no_skip
        .get_mut_response()
        .set_header(CONTENT_TYPE, "image/png");
    assert!(no_skip_plugin.apply_response_compression(&mut c_no_skip));

    assert_eq!(find_byte_simd(b"0123456789abcdef0123,xyz", b','), Some(20));
    assert_eq!(find_byte_simd(b"0123456789abcdef01234567", b','), None);

    let mut len_buf: MaybeUninit<[u8; USIZE_STACK_BUF_LEN]> = MaybeUninit::uninit();
    let big_len: usize = FAST_DIV100_MAX.saturating_add(77_777);
    assert_eq!(
        format_usize_stack(big_len, &mut len_buf),
        big_len.to_string()
    );

    assert!(!has_no_transform(
        "public, max-age=3600, s-maxage=7200, must-revalidate"
    ));
    assert!(!has_no_transform(
        "public, max-age=3600, nx-transform, max-age=10"
    ));
    assert!(has_no_transform(
        "public, max-age=3600, nx-transform, no-transform  , public"
    ));
    assert!(!has_no_transform(
        "public, max-age=3600, xno-transform, public"
    ));
    assert!(!has_no_transform(
        "public, max-age=3600, no-transformx, public"
    ));
    assert!(!has_no_transform("public, n1x, n1-x, n1-trxxxxxxx"));
    assert!(!has_no_transform("public, n1-x, max-age=1"));
    assert!(!has_no_transform("xno-transform, public"));
    assert!(has_no_transform("no-transform  , public"));

    let mut short_app_cfg: CompressionConfig = CompressionConfig::default().with_min_body_bytes(4);
    short_app_cfg.set_skip_mime_prefixes(vec![
        "application/".to_owned(),
        "audio/x-custom-codec".to_owned(),
        "img".to_owned(),
        "image/png".to_owned(),
        "x-custom-type/foo".to_owned(),
    ]);
    let short_app_plugin: CompressionPlugin = CompressionPlugin::new(short_app_cfg);
    let mut c_short_ct: Context = Context::default();
    put_req_header(c_short_ct.get_mut_request(), ACCEPT_ENCODING, "gzip");
    c_short_ct
        .get_mut_response()
        .set_status_code(200)
        .set_header(CONTENT_TYPE, "x")
        .set_body(b"hello world");
    assert!(short_app_plugin.apply_response_compression(&mut c_short_ct));

    let mut c_miss_first: Context = Context::default();
    put_req_header(c_miss_first.get_mut_request(), ACCEPT_ENCODING, "gzip");
    c_miss_first
        .get_mut_response()
        .set_status_code(200)
        .set_header(CONTENT_TYPE, "zzz/plain")
        .set_body(b"hello world");
    assert!(short_app_plugin.apply_response_compression(&mut c_miss_first));

    let mut c_app_hit: Context = Context::default();
    put_req_header(c_app_hit.get_mut_request(), ACCEPT_ENCODING, "gzip");
    c_app_hit
        .get_mut_response()
        .set_status_code(200)
        .set_header(CONTENT_TYPE, "application/json")
        .set_body(b"hello world");
    assert!(!short_app_plugin.apply_response_compression(&mut c_app_hit));

    for ct in [
        "application",
        "a123456789012345",
        "application/gzix",
        "application/gxxp",
    ] {
        let mut c_ct: Context = Context::default();
        put_req_header(c_ct.get_mut_request(), ACCEPT_ENCODING, "gzip");
        c_ct.get_mut_response()
            .set_status_code(200)
            .set_header(CONTENT_TYPE, ct)
            .set_body(b"hello world");
        assert!(plugin.apply_response_compression(&mut c_ct));
    }

    let mut c_non_match_lens: Context = Context::default();
    put_req_header(c_non_match_lens.get_mut_request(), ACCEPT_ENCODING, "gzip");
    c_non_match_lens
        .get_mut_response()
        .set_status_code(200)
        .set_header("x-44", "1")
        .set_header("x-twelve-chr", "1")
        .set_header("x-thirteen-13", "1")
        .set_header("x-sixteen-chars1", "1")
        .set_body(b"hello world");
    assert!(plugin.apply_response_compression(&mut c_non_match_lens));

    let br_body: Vec<u8> = Compress::Br
        .encode(b"hello brotli payload", 1024)
        .into_owned();
    let mut req_br: Request = Request::default();
    put_req_header(&mut req_br, CONTENT_ENCODING, "br");
    req_br.set_body(br_body);
    assert_eq!(plugin.decompress_request(&mut req_br), Ok(true));

    for bad_ce in ["xx", "xxxxxxx", "xxxxxxxx"] {
        let mut req_bad: Request = Request::default();
        put_req_header(&mut req_bad, CONTENT_ENCODING, bad_ce);
        req_bad.set_body(b"abc".to_vec());
        assert_eq!(
            plugin.decompress_request(&mut req_bad),
            Err(HttpStatus::UnsupportedMediaType)
        );
    }

    let gz_body: Vec<u8> = Compress::Gzip.encode(b"hello large map", 1024).into_owned();
    let mut req_large_cl: Request = Request::default();
    for i in 0..20usize {
        put_req_header(&mut req_large_cl, &format!("x-lh-{i}"), "1");
    }
    put_req_header(&mut req_large_cl, CONTENT_ENCODING, "gzip");
    put_req_header(&mut req_large_cl, CONTENT_LENGTH, "999");
    req_large_cl.set_body(gz_body);
    assert_eq!(plugin.decompress_request(&mut req_large_cl), Ok(true));
}

#[test]
fn test_compression_wave27_swar_and_vary_skip() {
    assert_eq!(find_byte_simd(b"gzip, br", b','), Some(4));
    assert_eq!(find_byte_simd(b"zstd, gzip", b','), Some(4));
    assert_eq!(find_byte_simd(b"abcdefghij", b','), None);
    let plugin: CompressionPlugin =
        CompressionPlugin::new(CompressionConfig::default().with_min_body_bytes(4));
    let mut ctx_small_vary_ae: Context = Context::default();
    put_req_header(
        ctx_small_vary_ae.get_mut_request(),
        ACCEPT_ENCODING,
        "zstd, br, gzip, deflate",
    );
    ctx_small_vary_ae
        .get_mut_response()
        .set_status_code(200)
        .set_header(VARY, "Accept-Encoding")
        .set_body(b"hello world compression test");
    assert!(plugin.apply_response_compression(&mut ctx_small_vary_ae));
    let mut ctx_large_vary_ae: Context = Context::default();
    put_req_header(
        ctx_large_vary_ae.get_mut_request(),
        ACCEPT_ENCODING,
        "gzip, deflate, br, zstd",
    );
    let resp_l: &mut Response = ctx_large_vary_ae.get_mut_response();
    resp_l
        .set_status_code(200)
        .set_header(VARY, "Accept-Encoding")
        .set_body(b"hello world compression test");
    for i in 0..20usize {
        resp_l.set_header(format!("x-lr-{i}"), "1");
    }
    assert!(plugin.apply_response_compression(&mut ctx_large_vary_ae));
    let mut ctx_large_vary_other: Context = Context::default();
    put_req_header(
        ctx_large_vary_other.get_mut_request(),
        ACCEPT_ENCODING,
        "gzip, deflate, br",
    );
    let resp_lo: &mut Response = ctx_large_vary_other.get_mut_response();
    resp_lo
        .set_status_code(200)
        .set_header(VARY, "Origin")
        .set_body(b"hello world compression test");
    for i in 0..20usize {
        resp_lo.set_header(format!("x-lr-{i}"), "1");
    }
    assert!(plugin.apply_response_compression(&mut ctx_large_vary_other));
}
