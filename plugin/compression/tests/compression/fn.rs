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
}
