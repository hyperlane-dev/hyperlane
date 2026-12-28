use super::*;

fn set_req_header(ctx: &mut Context, key: &str, val: &str) {
    let mut vals: VecDeque<String> = VecDeque::new();
    vals.push_back(val.to_owned());
    ctx.get_mut_request()
        .get_mut_headers()
        .insert(key.to_owned(), vals);
}

fn build_ctx(
    method: Method,
    path: &str,
    version: HttpVersion,
    body: &[u8],
    content_type: Option<&str>,
) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_method(method)
        .set_path(path.to_owned())
        .set_version(version);
    ctx.get_mut_response()
        .set_status_code(HttpStatus::Ok.code())
        .set_body(body);
    if let Some(ct) = content_type {
        ctx.get_mut_response().set_header(CONTENT_TYPE, ct);
    }
    ctx
}

async fn make_connected_streams() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let connect_task: JoinHandle<io::Result<TcpStream>> =
        spawn(async move { TcpStream::connect(addr).await });
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let client_tcp: TcpStream = connect_task.await.unwrap().unwrap();
    let stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    (stream, client_tcp)
}

#[test]
fn simd_and_scalar_primitives_cover_all_branches() {
    assert_eq!(find_byte_simd(b"0-5,10-15", b','), Some(3));
    assert_eq!(find_byte_simd(b"0-5", b','), None);
    let long_match: &[u8] = b"000000000000000000,1-2";
    assert_eq!(find_byte_simd(long_match, b','), Some(18));
    let long_miss: &[u8] = b"01234567890123456789";
    assert_eq!(find_byte_simd(long_miss, b','), None);
    let long_tail_match: &[u8] = b"0123456789012345,";
    assert_eq!(find_byte_simd(long_tail_match, b','), Some(16));
    assert!(validate_range_spec_bytes_simd(b"0-9, 10-20\t"));
    assert!(!validate_range_spec_bytes_simd(b"0-9x"));
    assert!(validate_range_spec_bytes_simd(
        b"0-1, 2-3, 4-5, 6-7, 8-9, 10-11\t"
    ));
    assert!(!validate_range_spec_bytes_simd(b"0-1, !2-3, 4-5, 6-7, 8-9"));
    assert!(!validate_range_spec_bytes_simd(b"0123456789012345z"));
    assert_eq!(trim_ows(b" \t0-5\t "), b"0-5");
    assert_eq!(trim_ows(b""), b"");
    assert_eq!(parse_ascii_usize(b""), None);
    assert_eq!(parse_ascii_usize(b"12a"), None);
    assert_eq!(parse_ascii_usize(b"999999999999999999999999999999"), None);
    assert_eq!(parse_ascii_usize(b"42"), Some(42));
    assert!(is_valid_boundary("abc-123_4.5+6"));
    assert!(!is_valid_boundary(""));
    assert!(!is_valid_boundary(&"a".repeat(71)));
    assert!(!is_valid_boundary("bad boundary"));
    assert_eq!(method_to_bit(&Method::Get), METHOD_BIT_GET);
    assert_eq!(method_to_bit(&Method::Head), METHOD_BIT_HEAD);
    assert_eq!(method_to_bit(&Method::Post), METHOD_BIT_POST);
    assert_eq!(method_to_bit(&Method::Put), METHOD_BIT_PUT);
    assert_eq!(method_to_bit(&Method::Patch), METHOD_BIT_PATCH);
    assert_eq!(method_to_bit(&Method::Delete), METHOD_BIT_DELETE);
    assert_eq!(method_to_bit(&Method::Options), METHOD_BIT_OPTIONS);
    assert_eq!(
        method_to_bit(&Method::Unknown("CUSTOM".to_owned())),
        METHOD_BIT_OTHER
    );
    let r: ByteRange = ByteRange::new(2, 5);
    assert_eq!(r.get_start(), 2);
    assert_eq!(r.get_end(), 5);
    assert_eq!(r.len(), 4);
    assert!(!r.is_empty());
}

#[test]
fn parse_range_header_covers_rfc9110_and_dos_limits() {
    assert_eq!(
        parse_range_header(b"bytes=0-1", 10, 4, 4),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"items=0-1", 10, 4, 64),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"bytes=", 10, 4, 64),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"bytes=0-1x", 10, 4, 64),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"bytes=0-1,,2-3", 10, 4, 64),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"bytes=0-1,2-3,4-5", 10, 2, 64),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"bytes=0123", 10, 4, 64),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"bytes=-", 10, 4, 64),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"bytes=--5", 10, 4, 64),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"bytes=5--", 10, 4, 64),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"bytes=1-2-3", 10, 4, 64),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"bytes=5-2", 10, 4, 64),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"bytes=0-999999999999999999999999999", 10, 4, 64),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"bytes=999999999999999999999999999-", 10, 4, 64),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"bytes=-0", 10, 4, 64),
        ParsedRangeHeader::Unsatisfiable
    );
    assert_eq!(
        parse_range_header(b"bytes=-5", 0, 4, 64),
        ParsedRangeHeader::Unsatisfiable
    );
    assert_eq!(
        parse_range_header(b"bytes=10-", 10, 4, 64),
        ParsedRangeHeader::Unsatisfiable
    );
    assert_eq!(
        parse_range_header(b"bytes=10-20", 10, 4, 64),
        ParsedRangeHeader::Unsatisfiable
    );
    assert_eq!(
        parse_range_header(b"BYTES=0-3", 10, 4, 64),
        ParsedRangeHeader::Satisfiable(vec![ByteRange::new(0, 3)])
    );
    assert_eq!(
        parse_range_header(b"bytes=7-99", 10, 4, 64),
        ParsedRangeHeader::Satisfiable(vec![ByteRange::new(7, 9)])
    );
    assert_eq!(
        parse_range_header(b"bytes=6-", 10, 4, 64),
        ParsedRangeHeader::Satisfiable(vec![ByteRange::new(6, 9)])
    );
    assert_eq!(
        parse_range_header(b"bytes=-4", 10, 4, 64),
        ParsedRangeHeader::Satisfiable(vec![ByteRange::new(6, 9)])
    );
    assert_eq!(
        parse_range_header(b"bytes=-50", 10, 4, 64),
        ParsedRangeHeader::Satisfiable(vec![ByteRange::new(0, 9)])
    );
    assert_eq!(
        parse_range_header(b"bytes=0-1, 4-5, -2", 10, 4, 64),
        ParsedRangeHeader::Satisfiable(vec![
            ByteRange::new(0, 1),
            ByteRange::new(4, 5),
            ByteRange::new(8, 9),
        ])
    );
}

#[test]
fn if_range_validation_and_config_errors_cover_all_branches() {
    let mut resp: Response = Response::default();
    assert!(!evaluate_if_range("   ", &resp));
    assert!(!evaluate_if_range("W/\"abc\"", &resp));
    assert!(!evaluate_if_range("w/\"abc\"", &resp));
    assert!(!evaluate_if_range("\"abc\"", &resp));
    resp.get_mut_headers()
        .insert(ETAG.to_owned(), VecDeque::new());
    assert!(!evaluate_if_range("\"abc\"", &resp));
    resp.set_header(ETAG, "W/\"abc\"");
    assert!(!evaluate_if_range("\"abc\"", &resp));
    resp.set_header(ETAG, "w/\"abc\"");
    assert!(!evaluate_if_range("\"abc\"", &resp));
    resp.set_header(ETAG, "unquoted");
    assert!(!evaluate_if_range("\"abc\"", &resp));
    resp.set_header(ETAG, "\"xyz\"");
    assert!(!evaluate_if_range("\"abc\"", &resp));
    resp.set_header(ETAG, "\"abc\"");
    assert!(evaluate_if_range("\"abc\"", &resp));
    resp.clear_headers();
    resp.set_header("X-Et", "nope");
    resp.get_mut_headers()
        .insert("ETag".to_owned(), VecDeque::new());
    assert!(!evaluate_if_range("\"upper\"", &resp));
    resp.set_header("ETag", "\"upper\"");
    assert!(evaluate_if_range("\"upper\"", &resp));
    resp.clear_headers();
    let date: &str = "Wed, 21 Oct 2015 07:28:00 GMT";
    assert!(!evaluate_if_range(date, &resp));
    resp.get_mut_headers()
        .insert(LAST_MODIFIED.to_owned(), VecDeque::new());
    assert!(!evaluate_if_range(date, &resp));
    resp.set_header("Last-Modified", date);
    assert!(evaluate_if_range(date, &resp));
    assert!(!evaluate_if_range("Thu, 22 Oct 2015 07:28:00 GMT", &resp));
    let e1: RangeError = RangeEngine::compile(RangeConfig::default().with_max_ranges(0))
        .err()
        .unwrap();
    assert!(e1.to_string().contains("0"));
    let e2: RangeError =
        RangeEngine::compile(RangeConfig::default().with_max_ranges(MAX_CONFIGURED_RANGES + 1))
            .err()
            .unwrap();
    assert!(matches!(e2, RangeError::InvalidMaxRanges(_)));
    let e3: RangeError = RangeEngine::compile(RangeConfig::default().with_max_header_bytes(0))
        .err()
        .unwrap();
    assert!(!e3.to_string().is_empty());
    let e4: RangeError = RangeEngine::compile(RangeConfig::default().with_boundary("bad value"))
        .err()
        .unwrap();
    assert!(e4.to_string().contains("bad value"));
    let e5: RangeError = RangeEngine::compile(RangeConfig::default().with_exact_path("no-slash"))
        .err()
        .unwrap();
    assert!(e5.to_string().contains("no-slash"));
    let e6: RangeError = RangeEngine::compile(RangeConfig::default().with_exact_path("/bad\x01"))
        .err()
        .unwrap();
    assert!(matches!(e6, RangeError::InvalidPath(_)));
    let e7: RangeError = RangeEngine::compile(
        RangeConfig::default()
            .with_exact_path("/dup/")
            .with_exact_path("/dup"),
    )
    .err()
    .unwrap();
    assert!(e7.to_string().contains("/dup"));
    let e8: RangeError = RangeEngine::compile(
        RangeConfig::default()
            .with_prefix_path("/p")
            .with_prefix_path("/p/"),
    )
    .err()
    .unwrap();
    assert!(matches!(e8, RangeError::DuplicatePath(_)));
    let e9: RangeError = RangeEngine::compile(RangeConfig::default().with_prefix_path("bad"))
        .err()
        .unwrap();
    assert!(matches!(e9, RangeError::InvalidPath(_)));
    assert!(!RangeError::AlreadyInitialized.to_string().is_empty());
}

#[test]
fn engine_scoping_slicing_multipart_monitor_and_416_work_end_to_end() {
    let scoped: RangeEngine = RangeEngine::compile(
        RangeConfig::default()
            .with_exact_path("/")
            .with_exact_path("/exact")
            .with_prefix_path("/media/video")
            .with_prefix_path("/media/audio")
            .with_allowed_methods(METHOD_MASK_GET_HEAD)
            .with_min_body_size(4)
            .with_advertise_accept_ranges(true)
            .with_boundary("test-boundary")
            .with_reject_response("unsat", "text/plain"),
    )
    .unwrap();
    assert_eq!(
        scoped.parse_range("bytes=0-2", 10),
        ParsedRangeHeader::Satisfiable(vec![ByteRange::new(0, 2)])
    );
    let mut ctx_post: Context = build_ctx(
        Method::Post,
        "/exact",
        HttpVersion::Http1_1,
        b"0123456789",
        None,
    );
    assert_eq!(scoped.evaluate_context(&mut ctx_post), Ok(Status::Continue));
    let mut ctx_miss: Context = build_ctx(
        Method::Get,
        "/other/file",
        HttpVersion::Http1_1,
        b"0123456789",
        None,
    );
    assert_eq!(scoped.evaluate_context(&mut ctx_miss), Ok(Status::Continue));
    let ctx_exact_only: RangeEngine =
        RangeEngine::compile(RangeConfig::default().with_exact_path("/only")).unwrap();
    let mut ctx_exact_miss: Context = build_ctx(
        Method::Get,
        "/nope",
        HttpVersion::Http1_1,
        b"0123456789",
        None,
    );
    assert_eq!(
        ctx_exact_only.evaluate_context(&mut ctx_exact_miss),
        Ok(Status::Continue)
    );
    let prefix_only: RangeEngine =
        RangeEngine::compile(RangeConfig::default().with_prefix_path("/media")).unwrap();
    let mut ctx_root_miss: Context =
        build_ctx(Method::Get, "/", HttpVersion::Http1_1, b"0123456789", None);
    assert_eq!(
        prefix_only.evaluate_context(&mut ctx_root_miss),
        Ok(Status::Continue)
    );
    let mut ctx_empty_req_hdr: Context = build_ctx(
        Method::Get,
        "/media/a",
        HttpVersion::Http1_1,
        b"0123456789",
        None,
    );
    ctx_empty_req_hdr
        .get_mut_request()
        .get_mut_headers()
        .insert(RANGE.to_owned(), VecDeque::new());
    ctx_empty_req_hdr
        .get_mut_request()
        .get_mut_headers()
        .insert("Range".to_owned(), VecDeque::new());
    set_req_header(&mut ctx_empty_req_hdr, "x-rng", "1");
    assert_eq!(
        prefix_only.evaluate_context(&mut ctx_empty_req_hdr),
        Ok(Status::Continue)
    );
    let mut ctx_404: Context = build_ctx(
        Method::Get,
        "/exact",
        HttpVersion::Http1_1,
        b"0123456789",
        None,
    );
    ctx_404.get_mut_response().set_status_code(404);
    assert_eq!(scoped.evaluate_context(&mut ctx_404), Ok(Status::Continue));
    let mut ctx_small: Context =
        build_ctx(Method::Get, "/exact", HttpVersion::Http1_1, b"ab", None);
    assert_eq!(
        scoped.evaluate_context(&mut ctx_small),
        Ok(Status::Continue)
    );
    let mut ctx_no_range: Context = build_ctx(
        Method::Get,
        "/",
        HttpVersion::Http1_1,
        b"0123456789",
        Some("text/plain"),
    );
    assert_eq!(
        scoped.evaluate_context(&mut ctx_no_range),
        Ok(Status::Continue)
    );
    assert_eq!(
        ctx_no_range
            .get_response()
            .get_headers()
            .get(ACCEPT_RANGES)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("bytes")
    );
    let mut ctx_existing_ar: Context = build_ctx(
        Method::Get,
        "/media/video/clip.mp4",
        HttpVersion::Http1_1,
        b"0123456789",
        Some("video/mp4"),
    );
    ctx_existing_ar
        .get_mut_response()
        .set_header("Accept-Ranges", "none");
    set_req_header(&mut ctx_existing_ar, "Range", "bytes=2-5");
    assert_eq!(
        scoped.evaluate_context(&mut ctx_existing_ar),
        Ok(Status::Continue)
    );
    assert_eq!(
        ctx_existing_ar.get_response().get_status_code(),
        HttpStatus::PartialContent.code()
    );
    assert_eq!(ctx_existing_ar.get_response().get_body(), b"2345");
    assert_eq!(
        ctx_existing_ar
            .get_response()
            .get_headers()
            .get(CONTENT_RANGE)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("bytes 2-5/10")
    );
    let mut ctx_multi: Context = build_ctx(
        Method::Get,
        "/media/audio/song.mp3",
        HttpVersion::Http1_1,
        b"abcdefghij",
        None,
    );
    set_req_header(&mut ctx_multi, RANGE, "bytes=0-1, 8-9");
    assert_eq!(
        scoped.evaluate_context(&mut ctx_multi),
        Ok(Status::Continue)
    );
    assert_eq!(
        ctx_multi.get_response().get_status_code(),
        HttpStatus::PartialContent.code()
    );
    let multi_ct: String = ctx_multi
        .get_response()
        .get_headers()
        .get(CONTENT_TYPE)
        .and_then(|v: &VecDeque<String>| v.back())
        .cloned()
        .unwrap();
    assert_eq!(multi_ct, "multipart/byteranges; boundary=test-boundary");
    let multi_str: String = String::from_utf8(ctx_multi.get_response().get_body().clone()).unwrap();
    assert!(multi_str.contains("Content-Type: application/octet-stream"));
    assert!(multi_str.contains("Content-Range: bytes 0-1/10"));
    assert!(multi_str.contains("Content-Range: bytes 8-9/10"));
    assert!(multi_str.ends_with("--test-boundary--\r\n"));
    let mut ctx_if_mismatch: Context = build_ctx(
        Method::Get,
        "/exact/",
        HttpVersion::Http1_1,
        b"0123456789",
        None,
    );
    ctx_if_mismatch
        .get_mut_response()
        .set_header(ETAG, "\"v2\"");
    set_req_header(&mut ctx_if_mismatch, RANGE, "bytes=0-3");
    set_req_header(&mut ctx_if_mismatch, IF_RANGE, "\"v1\"");
    assert_eq!(
        scoped.evaluate_context(&mut ctx_if_mismatch),
        Ok(Status::Continue)
    );
    assert_eq!(
        ctx_if_mismatch.get_response().get_status_code(),
        HttpStatus::Ok.code()
    );
    let mut ctx_if_match: Context = build_ctx(
        Method::Get,
        "/exact",
        HttpVersion::Http1_1,
        b"0123456789",
        None,
    );
    ctx_if_match.get_mut_response().set_header(ETAG, "\"v2\"");
    set_req_header(&mut ctx_if_match, RANGE, "bytes=0-3");
    set_req_header(&mut ctx_if_match, IF_RANGE, "\"v2\"");
    assert_eq!(
        scoped.evaluate_context(&mut ctx_if_match),
        Ok(Status::Continue)
    );
    assert_eq!(
        ctx_if_match.get_response().get_status_code(),
        HttpStatus::PartialContent.code()
    );
    let mut ctx_ignore: Context = build_ctx(
        Method::Get,
        "/exact",
        HttpVersion::Http1_1,
        b"0123456789",
        None,
    );
    set_req_header(&mut ctx_ignore, RANGE, "invalid=0-3");
    assert_eq!(
        scoped.evaluate_context(&mut ctx_ignore),
        Ok(Status::Continue)
    );
    let mut ctx_416_h1: Context = build_ctx(
        Method::Get,
        "/exact",
        HttpVersion::Http1_1,
        b"0123456789",
        None,
    );
    set_req_header(&mut ctx_416_h1, RANGE, "bytes=50-60");
    let wire_full: Vec<u8> = scoped.evaluate_context(&mut ctx_416_h1).unwrap_err();
    let wire_full_str: String = String::from_utf8(wire_full).unwrap();
    assert!(wire_full_str.starts_with("HTTP/1.1 416 Range Not Satisfiable\r\n"));
    assert!(wire_full_str.contains("content-range: bytes */10\r\n\r\nunsat"));
    let mut ctx_416_head: Context = build_ctx(
        Method::Head,
        "/exact",
        HttpVersion::Http1_1,
        b"0123456789",
        None,
    );
    set_req_header(&mut ctx_416_head, RANGE, "bytes=50-60");
    let wire_head: Vec<u8> = scoped.evaluate_context(&mut ctx_416_head).unwrap_err();
    let wire_head_str: String = String::from_utf8(wire_head).unwrap();
    assert!(wire_head_str.ends_with("content-range: bytes */10\r\n\r\n"));
    let mut ctx_416_h2: Context = build_ctx(
        Method::Get,
        "/exact",
        HttpVersion::Http2,
        b"0123456789",
        Some("application/octet-stream"),
    );
    ctx_416_h2
        .get_mut_response()
        .get_mut_headers()
        .insert(CONTENT_LENGTH.to_owned(), VecDeque::from(["10".to_owned()]));
    set_req_header(&mut ctx_416_h2, RANGE, "bytes=50-60");
    assert_eq!(
        scoped.evaluate_context(&mut ctx_416_h2),
        Ok(Status::Continue)
    );
    assert_eq!(
        ctx_416_h2.get_response().get_status_code(),
        HttpStatus::RangeNotSatisfiable.code()
    );
    assert_eq!(ctx_416_h2.get_response().get_body(), b"unsat");
    let mut ctx_416_h3_head: Context = build_ctx(
        Method::Head,
        "/exact",
        HttpVersion::Http3,
        b"0123456789",
        None,
    );
    set_req_header(&mut ctx_416_h3_head, RANGE, "bytes=50-60");
    assert_eq!(
        scoped.evaluate_context(&mut ctx_416_h3_head),
        Ok(Status::Continue)
    );
    assert_eq!(
        ctx_416_h3_head.get_response().get_status_code(),
        HttpStatus::RangeNotSatisfiable.code()
    );
    assert!(ctx_416_h3_head.get_response().get_body().is_empty());
    let snap: RangeMetricsSnapshot = scoped.metrics();
    assert_eq!(snap.get_served_206_single(), 2);
    assert_eq!(snap.get_served_206_multi(), 1);
    assert_eq!(snap.get_rejected_416(), 4);
    assert_eq!(snap.get_bypassed_if_range(), 1);
    assert!(snap.get_skipped() >= 5);
    assert!(snap.get_requests_total() >= 13);
    scoped.reset_metrics();
    assert_eq!(scoped.metrics().get_requests_total(), 0);
    let monitor: RangeEngine = RangeEngine::compile(
        RangeConfig::default()
            .with_mode(RangeMode::Monitor)
            .with_prefix_path("/")
            .with_advertise_accept_ranges(false),
    )
    .unwrap();
    let mut m_single: Context = build_ctx(
        Method::Get,
        "/any",
        HttpVersion::Http1_1,
        b"0123456789",
        None,
    );
    set_req_header(&mut m_single, RANGE, "bytes=0-3");
    assert_eq!(
        monitor.evaluate_context(&mut m_single),
        Ok(Status::Continue)
    );
    assert_eq!(m_single.get_response().get_status_code(), 200);
    let mut m_multi: Context = build_ctx(
        Method::Get,
        "/any",
        HttpVersion::Http1_1,
        b"0123456789",
        None,
    );
    set_req_header(&mut m_multi, RANGE, "bytes=0-1, 2-3");
    assert_eq!(monitor.evaluate_context(&mut m_multi), Ok(Status::Continue));
    assert_eq!(m_multi.get_response().get_status_code(), 200);
    let mut m_416: Context = build_ctx(
        Method::Get,
        "/any",
        HttpVersion::Http1_1,
        b"0123456789",
        None,
    );
    set_req_header(&mut m_416, RANGE, "bytes=99-100");
    assert_eq!(monitor.evaluate_context(&mut m_416), Ok(Status::Continue));
    assert_eq!(m_416.get_response().get_status_code(), 200);
    let m_snap: RangeMetricsSnapshot = monitor.metrics();
    assert_eq!(m_snap.get_served_206_single(), 1);
    assert_eq!(m_snap.get_served_206_multi(), 1);
    assert_eq!(m_snap.get_rejected_416(), 1);
    let no_adv: RangeEngine =
        RangeEngine::compile(RangeConfig::default().with_advertise_accept_ranges(false)).unwrap();
    let mut ctx_no_adv: Context = build_ctx(
        Method::Get,
        "/global",
        HttpVersion::Http1_1,
        b"0123456789",
        None,
    );
    assert_eq!(
        no_adv.evaluate_context(&mut ctx_no_adv),
        Ok(Status::Continue)
    );
    assert!(ctx_no_adv.get_response().get_headers().is_empty());
    let mut ctx_multi_ct: Context = build_ctx(
        Method::Get,
        "/global",
        HttpVersion::Http1_1,
        b"0123456789",
        Some("text/plain"),
    );
    set_req_header(&mut ctx_multi_ct, RANGE, "bytes=0-2, 5-7");
    assert_eq!(
        no_adv.evaluate_context(&mut ctx_multi_ct),
        Ok(Status::Continue)
    );
    let multi_ct_body: String =
        String::from_utf8(ctx_multi_ct.get_response().get_body().clone()).unwrap();
    assert!(multi_ct_body.contains("Content-Type: text/plain"));
}

#[test]
fn plugin_lifecycle_and_response_hook_integration_cover_all_paths() {
    let rt: Runtime = Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        assert!(!RangePlugin::is_initialized());
        assert!(RangePlugin::engine().is_none());
        assert_eq!(RangePlugin::metrics().get_requests_total(), 0);
        RangePlugin::reset_metrics();
        let (mut stream0, _client0): (Stream, TcpStream) = make_connected_streams().await;
        let mut ctx0: Context = build_ctx(
            Method::Get,
            "/uninit",
            HttpVersion::Http1_1,
            b"0123456789",
            None,
        );
        assert_eq!(
            RangeResponseHook::try_handle_sync(&mut stream0, &mut ctx0),
            Some(Status::Continue)
        );
        let uninit_reject: RangeResponseHook = RangeResponseHook {
            reject_416: Some((10, false)),
        };
        assert_eq!(
            uninit_reject.handle(&mut stream0, &mut ctx0).await,
            Status::Reject
        );
        let hook0: RangeResponseHook = RangeResponseHook::new(&mut stream0, &mut ctx0).await;
        assert_eq!(
            hook0.handle(&mut stream0, &mut ctx0).await,
            Status::Continue
        );
        assert!(RangePlugin::init(RangeConfig::default()).is_ok());
        assert!(RangePlugin::is_initialized());
        assert!(RangePlugin::engine().is_some());
        assert_eq!(
            RangePlugin::init(RangeConfig::default()).err(),
            Some(RangeError::AlreadyInitialized)
        );
        let (mut stream1, mut client1): (Stream, TcpStream) = make_connected_streams().await;
        let mut ctx_ok: Context = build_ctx(
            Method::Get,
            "/file",
            HttpVersion::Http1_1,
            b"abcdefghij",
            Some("text/plain"),
        );
        set_req_header(&mut ctx_ok, RANGE, "bytes=1-4");
        assert_eq!(
            RangeResponseHook::try_handle_sync(&mut stream1, &mut ctx_ok),
            Some(Status::Continue)
        );
        assert_eq!(ctx_ok.get_response().get_body(), b"bcde");
        let mut ctx_416: Context = build_ctx(
            Method::Get,
            "/file",
            HttpVersion::Http1_1,
            b"abcdefghij",
            Some("text/plain"),
        );
        set_req_header(&mut ctx_416, RANGE, "bytes=50-60");
        assert_eq!(
            RangeResponseHook::try_handle_sync(&mut stream1, &mut ctx_416),
            None
        );
        let hook_416: RangeResponseHook = RangeResponseHook::new(&mut stream1, &mut ctx_416).await;
        assert_eq!(
            hook_416.handle(&mut stream1, &mut ctx_416).await,
            Status::Reject
        );
        drop(stream1);
        let mut buf: Vec<u8> = Vec::new();
        let _: usize = client1.read_to_end(&mut buf).await.unwrap();
        let wire_text: String = String::from_utf8(buf).unwrap();
        assert!(wire_text.starts_with("HTTP/1.1 416 Range Not Satisfiable\r\n"));
        let (mut stream2, mut client2): (Stream, TcpStream) = make_connected_streams().await;
        let mut ctx_direct_416: Context = build_ctx(
            Method::Get,
            "/file",
            HttpVersion::Http1_1,
            b"abcdefghij",
            None,
        );
        set_req_header(&mut ctx_direct_416, RANGE, "bytes=99-100");
        let hook_direct_416: RangeResponseHook =
            RangeResponseHook::new(&mut stream2, &mut ctx_direct_416).await;
        assert_eq!(
            hook_direct_416
                .handle(&mut stream2, &mut ctx_direct_416)
                .await,
            Status::Reject
        );
        drop(stream2);
        let mut buf2: Vec<u8> = Vec::new();
        let _: usize = client2.read_to_end(&mut buf2).await.unwrap();
        assert!(String::from_utf8(buf2).unwrap().contains("bytes */10"));
        let (mut stream3, _client3): (Stream, TcpStream) = make_connected_streams().await;
        let mut ctx_direct_ok: Context = build_ctx(
            Method::Get,
            "/file",
            HttpVersion::Http1_1,
            b"abcdefghij",
            None,
        );
        let hook_direct_ok: RangeResponseHook =
            RangeResponseHook::new(&mut stream3, &mut ctx_direct_ok).await;
        assert_eq!(
            hook_direct_ok
                .handle(&mut stream3, &mut ctx_direct_ok)
                .await,
            Status::Continue
        );
        assert!(validate_range_spec_bytes_simd(b"0123456789-12345"));
        assert!(validate_range_spec_bytes_simd(
            b"0-1, 2-3, 4-5, 6-7, 8-9, 10-11, 12-13"
        ));
        let mut mixed_resp: Response = Response::default();
        mixed_resp
            .set_header("Content-Range", "bytes 0-1/10")
            .set_header("Content-Length", "10")
            .set_header("Content-Type", "text/plain")
            .set_header("X-Keep", "1");
        set_single_range_headers(&mut mixed_resp, "bytes 0-2/10", "3");
        assert!(!mixed_resp.get_headers().contains_key("Content-Range"));
        assert!(!mixed_resp.get_headers().contains_key("Content-Length"));
        assert_eq!(
            find_response_header_ci(&mixed_resp, CONTENT_RANGE),
            Some("bytes 0-2/10")
        );
        set_single_range_headers(&mut mixed_resp, "bytes 0-3/10", "4");
        assert_eq!(
            find_response_header_ci(&mixed_resp, CONTENT_RANGE),
            Some("bytes 0-3/10")
        );
        mixed_resp
            .set_header("Content-Range", "bytes 0-1/10")
            .set_header("Content-Length", "10");
        remove_three_response_headers_ci(
            &mut mixed_resp,
            CONTENT_RANGE,
            CONTENT_LENGTH,
            CONTENT_TYPE,
        );
        assert!(!mixed_resp.get_headers().contains_key("Content-Type"));
        let mut stack416: [MaybeUninit<u8>; WIRE_416_STACK_CAP] =
            [MaybeUninit::uninit(); WIRE_416_STACK_CAP];
        assert!(format_416_wire_stack(b"HTTP/1.1 416\r\n", 10, None, &mut stack416).is_some());
        let big_body: Vec<u8> = vec![b'x'; WIRE_416_STACK_CAP + 16];
        assert!(
            format_416_wire_stack(b"HTTP/1.1 416\r\n", 10, Some(&big_body), &mut stack416)
                .is_none()
        );
        let mut ka_ctx: Context = Context::default();
        assert!(take_pending_416(&mut ka_ctx).is_none());
        store_pending_416(&mut ka_ctx, 10, false);
        store_pending_416(&mut ka_ctx, 20, true);
        assert_eq!(take_pending_416(&mut ka_ctx), Some((20, true)));
        assert!(take_pending_416(&mut ka_ctx).is_none());
        let shared_416: ArcAnySendSync = Arc::clone(
            ka_ctx
                .get_attributes()
                .get(PENDING_416_ATTR_MAP_KEY)
                .unwrap(),
        );
        assert!(take_pending_416(&mut ka_ctx).is_none());
        store_pending_416(&mut ka_ctx, 30, false);
        drop(shared_416);
        assert_eq!(take_pending_416(&mut ka_ctx), Some((30, false)));
        ka_ctx
            .get_mut_attributes()
            .insert(PENDING_416_ATTR_MAP_KEY.to_owned(), Arc::new(1u8));
        assert!(take_pending_416(&mut ka_ctx).is_none());
        store_pending_416(&mut ka_ctx, 40, true);
        assert_eq!(take_pending_416(&mut ka_ctx), Some((40, true)));
        let mut big_cfg: RangeConfig = RangeConfig::default();
        big_cfg.set_reject_body("x".repeat(WIRE_416_STACK_CAP + 32));
        let big_eng: RangeEngine = RangeEngine::compile(big_cfg).unwrap();
        let (mut s_head, mut c_head): (Stream, TcpStream) = make_connected_streams().await;
        big_eng.send_http11_416_stack(&mut s_head, 10, true).await;
        drop(s_head);
        let mut h_buf: Vec<u8> = Vec::new();
        let _: usize = c_head.read_to_end(&mut h_buf).await.unwrap();
        assert!(String::from_utf8_lossy(&h_buf).contains("bytes */10"));
        let (mut s_big, mut c_big): (Stream, TcpStream) = make_connected_streams().await;
        big_eng.send_http11_416_stack(&mut s_big, 10, false).await;
        drop(s_big);
        let mut b_buf: Vec<u8> = Vec::new();
        let _: usize = c_big.read_to_end(&mut b_buf).await.unwrap();
        assert!(b_buf.len() > WIRE_416_STACK_CAP);
        assert!(RangePlugin::metrics().get_requests_total() >= 4);
        RangePlugin::reset_metrics();
        assert_eq!(RangePlugin::metrics().get_requests_total(), 0);
    });
}

#[test]
fn range_wave17_simd_fused_multi_and_large_headers_coverage() {
    assert_eq!(find_byte_simd(b"0123456789abcdef-tail", b'-'), Some(16));
    assert_eq!(find_byte_simd(b"0123456789-abcdef0123", b'-'), Some(10));
    let mut big_buf: [MaybeUninit<u8>; 20] = [MaybeUninit::uninit(); 20];
    assert_eq!(
        format_usize_stack(5_000_000_000, &mut big_buf),
        "5000000000"
    );

    assert_eq!(
        parse_range_header(b"bytes=   ", 100, 8, 256),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"bytes=99999999999999999999999-1", 100, 8, 256),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"bytes=0,1-2", 100, 8, 256),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"bytes=0a-1", 100, 8, 256),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"bytes=0-99999999999999999999999", 100, 8, 256),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"bytes=0-5 , 6-10", 100, 8, 256),
        ParsedRangeHeader::Satisfiable(vec![
            ByteRange { start: 0, end: 5 },
            ByteRange { start: 6, end: 10 },
        ])
    );
    assert_eq!(
        parse_range_header(b"bytes=0-5\t, 6-10", 100, 8, 256),
        ParsedRangeHeader::Satisfiable(vec![
            ByteRange { start: 0, end: 5 },
            ByteRange { start: 6, end: 10 },
        ])
    );
    assert_eq!(
        parse_range_header(b"bytes=0-5 6", 100, 8, 256),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"bytes=0-1,abc", 100, 8, 256),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"bytes=0-1,", 100, 8, 256),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"bytes=0-1,2", 100, 8, 256),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"bytes=0-1,-5", 100, 8, 256),
        ParsedRangeHeader::Satisfiable(vec![
            ByteRange { start: 0, end: 1 },
            ByteRange { start: 95, end: 99 },
        ])
    );
    assert_eq!(
        parse_range_header(b"bytes=0-1,-0", 100, 8, 256),
        ParsedRangeHeader::Satisfiable(vec![ByteRange { start: 0, end: 1 }])
    );
    assert_eq!(
        parse_range_header(b"bytes=0-1,-5", 0, 8, 256),
        ParsedRangeHeader::Unsatisfiable
    );
    assert_eq!(
        parse_range_header(b"bytes=0-1,-99999999999999999999999", 100, 8, 256),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"bytes=0-1,50-", 100, 8, 256),
        ParsedRangeHeader::Satisfiable(vec![
            ByteRange { start: 0, end: 1 },
            ByteRange { start: 50, end: 99 },
        ])
    );
    assert_eq!(
        parse_range_header(b"bytes=0-1,999-", 100, 8, 256),
        ParsedRangeHeader::Satisfiable(vec![ByteRange { start: 0, end: 1 }])
    );
    assert_eq!(
        parse_range_header(b"bytes=0-1,99999999999999999999999-", 100, 8, 256),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"bytes=0-1,99999999999999999999999-2", 100, 8, 256),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"bytes=0-1,5-2", 100, 8, 256),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"bytes=0-1,999-1000", 100, 8, 256),
        ParsedRangeHeader::Satisfiable(vec![ByteRange { start: 0, end: 1 }])
    );
    assert_eq!(
        parse_range_header(b"bytes=999-1000,2000-3000", 100, 8, 256),
        ParsedRangeHeader::Unsatisfiable
    );

    let mut large_resp: Response = Response::default();
    for idx in 0..24usize {
        large_resp.set_header(format!("x-r-{idx}"), "v");
    }
    large_resp.set_header("x-aa", "v");
    assert_eq!(find_response_header_ci(&large_resp, ETAG), None);
    large_resp.set_header("ETag", "\"v1\"");
    assert_eq!(find_response_header_ci(&large_resp, ETAG), Some("\"v1\""));
    large_resp.set_header(ETAG, "\"v2\"");
    assert_eq!(find_response_header_ci(&large_resp, ETAG), Some("\"v2\""));
    large_resp
        .get_mut_headers()
        .insert("x-empty".to_owned(), VecDeque::new());
    assert_eq!(find_response_header_ci(&large_resp, "x-empty"), None);
    large_resp
        .get_mut_headers()
        .insert("X-Empty-Ci".to_owned(), VecDeque::new());
    assert_eq!(find_response_header_ci(&large_resp, "x-empty-ci"), None);
    set_single_range_headers(&mut large_resp, "bytes 0-1/10", "2");
    assert_eq!(
        find_response_header_ci(&large_resp, CONTENT_RANGE),
        Some("bytes 0-1/10")
    );

    let mut small_resp_empty_val: Response = Response::default();
    small_resp_empty_val.set_header("x-13-chars-aa", "v");
    small_resp_empty_val.set_header("x-14-chars-aaa", "v");
    set_single_range_headers(&mut small_resp_empty_val, "bytes 0-1/10", "2");
    let mut small_resp_cl_only: Response = Response::default();
    small_resp_cl_only
        .get_mut_headers()
        .insert(CONTENT_LENGTH.to_owned(), VecDeque::from(["10".to_owned()]));
    set_single_range_headers(&mut small_resp_cl_only, "bytes 0-1/10", "2");

    let mut small_req: Request = Request::default();
    small_req
        .get_mut_headers()
        .insert("x-555".to_owned(), VecDeque::from(["v".to_owned()]));
    small_req
        .get_mut_headers()
        .insert("x-888888".to_owned(), VecDeque::from(["v".to_owned()]));
    let sm_hdrs: RangeRequestHeaders<'_> = extract_range_request_headers(&small_req);
    assert!(sm_hdrs.range.is_none());

    let mut large_req: Request = Request::default();
    for idx in 0..24usize {
        large_req
            .get_mut_headers()
            .insert(format!("x-q-{idx}"), VecDeque::from(["v".to_owned()]));
    }
    let lg_none: RangeRequestHeaders<'_> = extract_range_request_headers(&large_req);
    assert!(lg_none.range.is_none());
    large_req
        .get_mut_headers()
        .insert("Range".to_owned(), VecDeque::from(["bytes=0-1".to_owned()]));
    large_req
        .get_mut_headers()
        .insert("If-Range".to_owned(), VecDeque::from(["\"v1\"".to_owned()]));
    large_req
        .get_mut_headers()
        .insert("x-empty-req".to_owned(), VecDeque::new());
    assert_eq!(find_request_header_ci(&large_req, "x-empty-req"), None);
    let lg_ci: RangeRequestHeaders<'_> = extract_range_request_headers(&large_req);
    assert_eq!(lg_ci.range, Some("bytes=0-1"));
    assert_eq!(lg_ci.if_range, Some("\"v1\""));
    large_req
        .get_mut_headers()
        .insert(RANGE.to_owned(), VecDeque::from(["bytes=0-2".to_owned()]));
    assert_eq!(find_request_header_ci(&large_req, RANGE), Some("bytes=0-2"));

    assert!(path_matches_prefix_segment(b"/a", b"/"));
    assert!(!path_matches_prefix_segment(b"/a", b"/api/v1"));
    assert!(path_matches_prefix_segment(b"/api", b"/api"));
    assert!(!path_matches_prefix_segment(b"/apiv2", b"/api"));

    let mut many_exact_cfg: RangeConfig = RangeConfig::default();
    let mut exacts: Vec<String> = vec!["/".to_owned()];
    for idx in 0..10usize {
        exacts.push(format!("/asset-{idx}"));
    }
    many_exact_cfg.set_exact_paths(exacts);
    let many_eng: RangeEngine = RangeEngine::compile(many_exact_cfg).unwrap();
    assert!(many_eng.inner.matches_route("///"));
    assert!(many_eng.inner.matches_route("/asset-5"));
    assert!(!many_eng.inner.matches_route("/asset-99"));

    let mut root_pfx_cfg: RangeConfig = RangeConfig::default();
    root_pfx_cfg
        .set_exact_paths(vec!["/only".to_owned()])
        .set_prefix_paths(vec!["/".to_owned(), "/files".to_owned()]);
    let root_pfx_eng: RangeEngine = RangeEngine::compile(root_pfx_cfg).unwrap();
    assert!(root_pfx_eng.inner.matches_route("/anything"));

    let mut pfx_only_cfg: RangeConfig = RangeConfig::default();
    pfx_only_cfg.set_prefix_paths(vec!["/media/video".to_owned()]);
    let pfx_only_eng: RangeEngine = RangeEngine::compile(pfx_only_cfg).unwrap();
    assert!(!pfx_only_eng.inner.matches_route("/m"));
    assert!(!pfx_only_eng.inner.matches_route("/music"));
    assert!(!pfx_only_eng.inner.matches_route("/music-is-great"));
    assert!(pfx_only_eng.inner.matches_route("/media/video/1.mp4"));
    assert_eq!(
        parse_range_header(b"bytes=", 100, 8, 256),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(
            b"bytes=18446744073709551614-18446744073709551615",
            100,
            8,
            256
        ),
        ParsedRangeHeader::Unsatisfiable
    );
    assert_eq!(
        parse_range_header(b"bytes=99999999999999999999-10", 100, 8, 256),
        ParsedRangeHeader::Ignore
    );
    assert_eq!(
        parse_range_header(b"bytes=0-99999999999999999999", 100, 8, 256),
        ParsedRangeHeader::Ignore
    );
    let mut r_same: Response = Response::default();
    r_same.get_mut_headers().insert(
        CONTENT_RANGE.to_owned(),
        VecDeque::from(["bytes 0-1/10".to_owned()]),
    );
    r_same
        .get_mut_headers()
        .insert(CONTENT_LENGTH.to_owned(), VecDeque::from(["2".to_owned()]));
    set_single_range_headers(&mut r_same, "bytes 0-1/10", "2");
    set_single_range_headers(&mut r_same, "bytes 0-2/10", "3");
    r_same
        .get_mut_headers()
        .get_mut(CONTENT_RANGE)
        .unwrap()
        .clear();
    r_same
        .get_mut_headers()
        .get_mut(CONTENT_LENGTH)
        .unwrap()
        .clear();
    set_single_range_headers(&mut r_same, "bytes 0-1/10", "2");
    let mut r_mc_cr: Response = Response::default();
    r_mc_cr.get_mut_headers().insert(
        "Content-Range".to_owned(),
        VecDeque::from(["old".to_owned()]),
    );
    set_single_range_headers(&mut r_mc_cr, "bytes 0-1/10", "2");
    let mut r_mc_cl: Response = Response::default();
    r_mc_cl.get_mut_headers().insert(
        "Content-Length".to_owned(),
        VecDeque::from(["old".to_owned()]),
    );
    set_single_range_headers(&mut r_mc_cl, "bytes 0-1/10", "2");
    assert_eq!(path_mix_index(b"/ab", 2), usize::from(b'a'));
    let mut big_ctx: Context = Context::default();
    for i in 0..40usize {
        big_ctx.set_attribute(format!("k-{i}"), i);
    }
    assert!(take_pending_416(&mut big_ctx).is_none());
    store_pending_416(&mut big_ctx, 512, true);
    assert_eq!(take_pending_416(&mut big_ctx), Some((512, true)));
    assert!(take_pending_416(&mut big_ctx).is_none());
    let mut sm_ctx: Context = Context::default();
    sm_ctx.set_attribute("other", 1u8);
    assert!(take_pending_416(&mut sm_ctx).is_none());
    let mut short_ex_cfg: RangeConfig = RangeConfig::default();
    short_ex_cfg
        .set_exact_paths(vec!["/a".to_owned(), "/abcd".to_owned()])
        .set_prefix_paths(vec!["/media".to_owned()]);
    let short_ex_eng: RangeEngine = RangeEngine::compile(short_ex_cfg).unwrap();
    assert!(!short_ex_eng.inner.matches_route("/abc"));
    assert!(!short_ex_eng.inner.matches_route("/axxx"));
    assert!(!short_ex_eng.inner.matches_route("/ab"));
    assert!(!short_ex_eng.inner.matches_route("/media_extra"));
    let mut large_ex_cfg: RangeConfig = RangeConfig::default();
    let large_ex_paths: Vec<String> = (0..24usize)
        .map(|i: usize| format!("/zasset-{i:02}"))
        .collect();
    large_ex_cfg.set_exact_paths(large_ex_paths);
    let large_ex_eng: RangeEngine = RangeEngine::compile(large_ex_cfg).unwrap();
    assert!(large_ex_eng.inner.matches_route("/zasset-05"));
    assert!(!large_ex_eng.inner.matches_route("/zasset-99"));
}
