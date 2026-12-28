use super::*;

async fn make_test_stream() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(addr), listener.accept());
    let client: TcpStream = client_res.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    (
        Stream::new(server_tcp, RequestConfig::default(), false),
        client,
    )
}

async fn read_available(client: &mut TcpStream) -> String {
    let mut buf: [u8; 4096] = [0u8; 4096];
    let n: usize = client.read(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

#[test]
fn test_multipart_helpers_magic_sniffing_bmh_and_errors() {
    assert_eq!(
        MultipartPlugin::extract_boundary("application/json; boundary=abc"),
        None
    );
    assert_eq!(
        MultipartPlugin::extract_boundary("multipart/form-data"),
        None
    );
    assert_eq!(
        MultipartPlugin::extract_boundary(
            "multipart/form-data; a=1; something=else; boundary=\"QUOTED\""
        ),
        Some("QUOTED")
    );
    assert_eq!(
        MultipartPlugin::extract_boundary("multipart/form-data; boundary=\"\""),
        None
    );
    let long_boundary: String = format!("multipart/form-data; boundary={}", "b".repeat(71));
    assert_eq!(MultipartPlugin::extract_boundary(&long_boundary), None);
    assert_eq!(
        MultipartPlugin::sanitize_filename("dir/a\x01:b.txt"),
        "ab.txt"
    );
    assert_eq!(
        MultipartPlugin::sanitize_filename("/path/..."),
        FALLBACK_FILENAME
    );
    assert_eq!(
        MultipartPlugin::sniff_magic_mime(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]),
        Some(MIME_PNG)
    );
    assert_eq!(
        MultipartPlugin::sniff_magic_mime(&[0xff, 0xd8, 0xff]),
        Some(MIME_JPEG)
    );
    assert_eq!(MultipartPlugin::sniff_magic_mime(b"GIF87a"), Some(MIME_GIF));
    assert_eq!(MultipartPlugin::sniff_magic_mime(b"GIF89a"), Some(MIME_GIF));
    assert_eq!(
        MultipartPlugin::sniff_magic_mime(b"RIFF1234WEBP"),
        Some(MIME_WEBP)
    );
    assert_eq!(MultipartPlugin::sniff_magic_mime(b"RIFF1234XXXX"), None);
    assert_eq!(
        MultipartPlugin::sniff_magic_mime(b"%PDF-1.7"),
        Some(MIME_PDF)
    );
    assert_eq!(
        MultipartPlugin::sniff_magic_mime(&[b'P', b'K', 0x03, 0x04]),
        Some(MIME_ZIP)
    );
    assert_eq!(
        MultipartPlugin::sniff_magic_mime(&[0x1f, 0x8b]),
        Some(MIME_GZIP)
    );
    assert_eq!(MultipartPlugin::sniff_magic_mime(b""), None);
    assert_eq!(MultipartPlugin::sniff_magic_mime(b"x"), None);
    assert_eq!(MultipartPlugin::sniff_magic_mime(b"xy"), None);
    assert_eq!(MultipartPlugin::sniff_magic_mime(b"xyz"), None);
    assert_eq!(MultipartPlugin::sniff_magic_mime(b"xyzw"), None);
    assert_eq!(MultipartPlugin::sniff_magic_mime(b"xyzwa"), None);
    assert_eq!(MultipartPlugin::sniff_magic_mime(b"xyzwab"), None);
    assert_eq!(MultipartPlugin::sniff_magic_mime(b"xyzwabcd"), None);
    assert_eq!(MultipartPlugin::sniff_magic_mime(b"xyzwabcdefgh"), None);
    assert_eq!(find_boundary_simd(b"abc", b""), None);
    assert_eq!(find_boundary_simd(b"a", b"abX"), None);
    assert_eq!(find_boundary_simd(b"zzXacX", b"abX"), None);
    assert_eq!(find_boundary_simd(b"zzXacXabX", b"abX"), Some(6));
    assert_eq!(
        find_boundary_simd(b"01234567890123456789aZXabX", b"abX"),
        Some(23)
    );
    assert_eq!(find_boundary_simd(b"01234567890123456789aZX", b"abX"), None);
    assert_eq!(parse_content_disposition("form-data"), ("", None));
    assert_eq!(find_crlf_crlf(b"abc"), None);
    assert_eq!(find_crlf_crlf(b"aaa\n"), None);
    assert_eq!(find_crlf_crlf(b"\raa\n"), None);
    assert_eq!(find_crlf_crlf(b"\r\na\n"), None);
    assert_eq!(find_crlf_crlf(b"aaa\r\n\r\n"), Some(3));
    assert_eq!(
        parse_content_disposition("form-data; noval; other=1; name=\"k\""),
        ("k", None)
    );
    assert!(!is_multipart_content_type("text/plain"));
    assert!(!is_multipart_content_type("application/octet-stream"));
    assert!(is_multipart_content_type("multipart/form-data; boundary=X"));
    let all_errors: [MultipartError; 8] = [
        MultipartError::MissingBoundary,
        MultipartError::MalformedBody,
        MultipartError::TotalTooLarge,
        MultipartError::TooManyParts,
        MultipartError::TooManyFiles,
        MultipartError::FileTooLarge,
        MultipartError::FieldTooLarge,
        MultipartError::DisallowedMime,
    ];
    for err in all_errors {
        assert!(!err.to_string().is_empty());
        let _: u8 = reject_code_for_error(err);
    }
}

#[test]
fn test_multipart_parse_sanitize_sniff_and_limits() {
    let config: MultipartConfig = MultipartConfig::default()
        .with_max_total_bytes(4096)
        .with_max_file_bytes(1024)
        .with_max_files(2)
        .with_allowed_mime_prefixes(["image/png", "application/pdf"]);
    let plugin: MultipartPlugin = MultipartPlugin::new(config);
    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(
        b"--BOUND\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello world\r\n",
    );
    body.extend_from_slice(
        b"--BOUND\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"../../etc/evil.png\"\r\nContent-Type: text/plain\r\nX-Extra: 1\r\nMalformedHeaderLine\r\n\r\n",
    );
    body.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x01]);
    body.extend_from_slice(b"\r\n--BOUND--\r\n");
    let parsed: ParsedMultipart = plugin
        .parse_bytes("multipart/form-data; boundary=BOUND", &body)
        .unwrap();
    assert_eq!(parsed.field("title"), Some("hello world"));
    assert_eq!(parsed.field("missing"), None);
    let file: &UploadedFile = parsed.file("avatar").unwrap();
    assert!(parsed.file("missing").is_none());
    assert_eq!(file.get_filename(), "evil.png");
    assert_eq!(file.get_content_type(), "image/png");
    assert_eq!(file.get_data().len(), 10);
    let mut req: Request = Request::default();
    assert_eq!(
        plugin.parse_request(&req),
        Err(MultipartError::MissingBoundary)
    );
    req.get_mut_headers().insert(
        CONTENT_TYPE.to_owned(),
        VecDeque::from(["multipart/form-data; boundary=BOUND".to_owned()]),
    );
    req.set_body(body.clone());
    assert!(plugin.parse_request(&req).is_ok());
    let mut bad_mime_body: Vec<u8> = Vec::new();
    bad_mime_body.extend_from_slice(
        b"--BOUND\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"a.bin\"\r\nContent-Type: a/b\r\n\r\nplain-bytes\r\n--BOUND--\r\n",
    );
    assert_eq!(
        plugin.parse_bytes("multipart/form-data; boundary=BOUND", &bad_mime_body),
        Err(MultipartError::DisallowedMime)
    );
    let mut small_total_cfg: MultipartConfig = MultipartConfig::default().with_max_total_bytes(4);
    let small_total_plugin: MultipartPlugin = MultipartPlugin::new(small_total_cfg.clone());
    assert_eq!(
        small_total_plugin.parse_bytes("multipart/form-data; boundary=B", b"12345"),
        Err(MultipartError::TotalTooLarge)
    );
    small_total_cfg
        .set_max_total_bytes(0)
        .set_max_parts(0)
        .set_max_files(0)
        .set_max_file_bytes(0)
        .set_max_field_bytes(0)
        .set_sniff_mime(false);
    let unlimited_plugin: MultipartPlugin = MultipartPlugin::new(small_total_cfg);
    let lf_body: &[u8] =
        b"--B\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nplain\n--B\r\nContent-Disposition: form-data; name=\"k\"\r\n\r\nv--B--";
    let lf_parsed: ParsedMultipart = unlimited_plugin
        .parse_bytes("multipart/form-data; boundary=B", lf_body)
        .unwrap();
    assert_eq!(lf_parsed.field("k"), Some("v"));
    assert_eq!(
        lf_parsed.file("f").unwrap().get_content_type(),
        MIME_OCTET_STREAM
    );
    assert_eq!(
        unlimited_plugin.parse_bytes("multipart/form-data; boundary=B", b"--B"),
        Err(MultipartError::MalformedBody)
    );
    assert_eq!(
        unlimited_plugin.parse_bytes("multipart/form-data; boundary=B", b"--BXX"),
        Err(MultipartError::MalformedBody)
    );
    assert_eq!(
        unlimited_plugin.parse_bytes("multipart/form-data; boundary=B", b"--B\r\nno-end"),
        Err(MultipartError::MalformedBody)
    );
    assert_eq!(
        unlimited_plugin.parse_bytes("multipart/form-data; boundary=B", b"--B\r\nno-sep\r\n--B--"),
        Err(MultipartError::MalformedBody)
    );
    assert_eq!(
        unlimited_plugin.parse_bytes(
            "multipart/form-data; boundary=B",
            b"--B\r\n\xff\xfe\r\n\r\nval\r\n--B--"
        ),
        Err(MultipartError::MalformedBody)
    );
    assert_eq!(
        unlimited_plugin.parse_bytes(
            "multipart/form-data; boundary=B",
            b"--B\r\nContent-Disposition: form-data\r\n\r\nval\r\n--B--"
        ),
        Err(MultipartError::MalformedBody)
    );
    assert_eq!(
        unlimited_plugin.parse_bytes(
            "multipart/form-data; boundary=B",
            b"--B\r\nContent-Disposition: form-data; name=\"k\"\r\n\r\n\xff\xfe\r\n--B--"
        ),
        Err(MultipartError::MalformedBody)
    );
    let mut strict_cfg: MultipartConfig = MultipartConfig::default();
    strict_cfg
        .set_max_parts(1)
        .set_max_files(1)
        .set_max_file_bytes(2)
        .set_max_field_bytes(2);
    let strict_plugin: MultipartPlugin = MultipartPlugin::new(strict_cfg);
    assert_eq!(
        strict_plugin.parse_bytes(
            "multipart/form-data; boundary=B",
            b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n2\r\n--B--"
        ),
        Err(MultipartError::TooManyParts)
    );
    assert_eq!(
        strict_plugin.parse_bytes(
            "multipart/form-data; boundary=B",
            b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n123\r\n--B--"
        ),
        Err(MultipartError::FieldTooLarge)
    );
    assert_eq!(
        strict_plugin.parse_bytes(
            "multipart/form-data; boundary=B",
            b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x\"\r\n\r\n123\r\n--B--"
        ),
        Err(MultipartError::FileTooLarge)
    );
    let mut one_file_cfg: MultipartConfig = MultipartConfig::default().with_max_files(1);
    one_file_cfg.set_max_parts(5);
    let one_file_plugin: MultipartPlugin = MultipartPlugin::new(one_file_cfg);
    assert_eq!(
        one_file_plugin.parse_bytes(
            "multipart/form-data; boundary=B",
            b"--B\r\nContent-Disposition: form-data; name=\"f1\"; filename=\"a\"\r\n\r\n1\r\n--B\r\nContent-Disposition: form-data; name=\"f2\"; filename=\"b\"\r\n\r\n2\r\n--B--"
        ),
        Err(MultipartError::TooManyFiles)
    );
}

#[tokio::test]
async fn test_multipart_global_singleton_and_hook() {
    let (mut stream, mut client): (Stream, TcpStream) = make_test_stream().await;
    let mut ctx: Context = Context::default();
    assert!(MultipartPlugin::get().is_none());
    assert_eq!(
        MultipartHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let uninit_hook: MultipartHook = MultipartHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        uninit_hook.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let _: &'static MultipartPlugin = MultipartPlugin::init(
        MultipartConfig::default()
            .with_max_total_bytes(256)
            .with_allowed_mime_prefixes(["image/png"]),
    );
    assert!(MultipartPlugin::get().is_some());
    let mut no_ct_ctx: Context = Context::default();
    assert_eq!(
        MultipartHook::try_handle_sync(&mut stream, &mut no_ct_ctx),
        Some(Status::Continue)
    );
    let hook_no_ct: MultipartHook = MultipartHook::new(&mut stream, &mut no_ct_ctx).await;
    assert_eq!(
        hook_no_ct.handle(&mut stream, &mut no_ct_ctx).await,
        Status::Continue
    );
    let mut non_mp_ctx: Context = Context::default();
    non_mp_ctx.get_mut_request().get_mut_headers().insert(
        CONTENT_TYPE.to_owned(),
        VecDeque::from(["application/json".to_owned()]),
    );
    assert_eq!(
        MultipartHook::try_handle_sync(&mut stream, &mut non_mp_ctx),
        Some(Status::Continue)
    );
    let hook_non_mp: MultipartHook = MultipartHook::new(&mut stream, &mut non_mp_ctx).await;
    assert_eq!(
        hook_non_mp.handle(&mut stream, &mut non_mp_ctx).await,
        Status::Continue
    );
    let valid_body: &[u8] = b"--B\r\nContent-Disposition: form-data; name=\"k\"\r\n\r\nv\r\n--B--";
    let mut valid_sync_ctx: Context = Context::default();
    valid_sync_ctx.get_mut_request().get_mut_headers().insert(
        CONTENT_TYPE.to_owned(),
        VecDeque::from(["multipart/form-data; boundary=B".to_owned()]),
    );
    valid_sync_ctx
        .get_mut_request()
        .set_body(valid_body.to_vec());
    assert_eq!(
        MultipartHook::try_handle_sync(&mut stream, &mut valid_sync_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        ParsedMultipart::from_context(&valid_sync_ctx)
            .unwrap()
            .field("k"),
        Some("v")
    );
    let mut valid_async_ctx: Context = Context::default();
    valid_async_ctx.get_mut_request().get_mut_headers().insert(
        CONTENT_TYPE.to_owned(),
        VecDeque::from(["multipart/form-data; boundary=B".to_owned()]),
    );
    valid_async_ctx
        .get_mut_request()
        .set_body(valid_body.to_vec());
    let _: Option<ArcAnySendSync> = valid_async_ctx
        .get_mut_attributes()
        .insert("other".to_owned(), Arc::new(1u8));
    let hook_valid: MultipartHook = MultipartHook::new(&mut stream, &mut valid_async_ctx).await;
    assert_eq!(
        hook_valid.handle(&mut stream, &mut valid_async_ctx).await,
        Status::Continue
    );
    assert_eq!(
        ParsedMultipart::from_context(&valid_async_ctx)
            .unwrap()
            .field("k"),
        Some("v")
    );
    let mut err_400_ctx: Context = Context::default();
    err_400_ctx.get_mut_request().get_mut_headers().insert(
        CONTENT_TYPE.to_owned(),
        VecDeque::from(["multipart/form-data".to_owned()]),
    );
    assert_eq!(
        MultipartHook::try_handle_sync(&mut stream, &mut err_400_ctx),
        None
    );
    let hook_400: MultipartHook = MultipartHook::new(&mut stream, &mut err_400_ctx).await;
    assert_eq!(
        hook_400.handle(&mut stream, &mut err_400_ctx).await,
        Status::Reject
    );
    assert!(
        read_available(&mut client)
            .await
            .starts_with("HTTP/1.1 400")
    );
    let mut err_413_ctx: Context = Context::default();
    err_413_ctx.get_mut_request().get_mut_headers().insert(
        CONTENT_TYPE.to_owned(),
        VecDeque::from(["multipart/form-data; boundary=B".to_owned()]),
    );
    err_413_ctx.get_mut_request().set_body(vec![b'a'; 300]);
    assert_eq!(
        MultipartHook::try_handle_sync(&mut stream, &mut err_413_ctx),
        None
    );
    let hook_413: MultipartHook = MultipartHook::new(&mut stream, &mut err_413_ctx).await;
    assert_eq!(
        hook_413.handle(&mut stream, &mut err_413_ctx).await,
        Status::Reject
    );
    assert!(
        read_available(&mut client)
            .await
            .starts_with("HTTP/1.1 413")
    );
    let mut err_415_ctx: Context = Context::default();
    err_415_ctx.get_mut_request().get_mut_headers().insert(
        CONTENT_TYPE.to_owned(),
        VecDeque::from(["multipart/form-data; boundary=B".to_owned()]),
    );
    err_415_ctx.get_mut_request().set_body(
        b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B--"
            .to_vec(),
    );
    let hook_415: MultipartHook = MultipartHook::new(&mut stream, &mut err_415_ctx).await;
    assert_eq!(
        hook_415.handle(&mut stream, &mut err_415_ctx).await,
        Status::Reject
    );
    assert!(
        read_available(&mut client)
            .await
            .starts_with("HTTP/1.1 415")
    );
    let mut fp_haystack: Vec<u8> = b"01234567--XXXXboundary0123456789".to_vec();
    fp_haystack.extend_from_slice(b"--REALboundary");
    assert_eq!(
        find_boundary_simd(&fp_haystack, b"--REALboundary"),
        Some(32)
    );
}

#[test]
fn multipart_wave17_coverage_edges() {
    let mut small_hdrs: RequestHeaders = RequestHeaders::default();
    small_hdrs.insert(
        "host".to_owned(),
        VecDeque::from(["example.com".to_owned()]),
    );
    assert_eq!(find_content_type_header(&small_hdrs), None);
    let mut large_hdrs: RequestHeaders = RequestHeaders::default();
    for idx in 0..24usize {
        large_hdrs.insert(format!("x-h-{idx}"), VecDeque::from([format!("v-{idx}")]));
    }
    assert_eq!(find_content_type_header(&large_hdrs), None);
    large_hdrs.insert(
        CONTENT_TYPE.to_owned(),
        VecDeque::from(["multipart/form-data; boundary=B".to_owned()]),
    );
    assert_eq!(
        find_content_type_header(&large_hdrs),
        Some("multipart/form-data; boundary=B")
    );

    let mut ctx: Context = Context::default();
    put_parsed_multipart(&mut ctx, ParsedMultipart::default());
    put_parsed_multipart(&mut ctx, ParsedMultipart::default());
    let shared_form: ArcAnySendSync = Arc::clone(
        ctx.get_attributes()
            .get(ATTR_PARSED_MULTIPART_MAP_KEY)
            .unwrap(),
    );
    put_parsed_multipart(&mut ctx, ParsedMultipart::default());
    drop(shared_form);
    ctx.get_mut_attributes()
        .insert(ATTR_PARSED_MULTIPART_MAP_KEY.to_owned(), Arc::new(1u8));
    put_parsed_multipart(&mut ctx, ParsedMultipart::default());

    stash_multipart_reject(&mut ctx, REJECT_CODE_BAD_REQUEST);
    stash_multipart_reject(&mut ctx, REJECT_CODE_TOO_LARGE);
    let shared_rej: ArcAnySendSync = Arc::clone(
        ctx.get_attributes()
            .get(ATTR_MULTIPART_REJECT_MAP_KEY)
            .unwrap(),
    );
    stash_multipart_reject(&mut ctx, REJECT_CODE_DISALLOWED_MIME);
    drop(shared_rej);
    ctx.get_mut_attributes()
        .insert(ATTR_MULTIPART_REJECT_MAP_KEY.to_owned(), Arc::new("bad"));
    stash_multipart_reject(&mut ctx, REJECT_CODE_BAD_REQUEST);
    assert_eq!(
        take_multipart_reject(&mut ctx),
        Some(REJECT_CODE_BAD_REQUEST)
    );

    assert_eq!(
        MultipartPlugin::extract_boundary("application/x-hello; boundary=abc"),
        None
    );
    assert_eq!(MultipartPlugin::sanitize_filename("a\\b\\ok.txt"), "ok.txt");
    assert_eq!(MultipartPlugin::sanitize_filename("..."), FALLBACK_FILENAME);
    assert_eq!(
        MultipartPlugin::sanitize_filename("...\x01:"),
        FALLBACK_FILENAME
    );
    let long_name: String = "a".repeat(140);
    assert_eq!(MultipartPlugin::sanitize_filename(&long_name).len(), 128);
    assert_eq!(
        MultipartPlugin::sanitize_filename("caf\u{00e9}.txt"),
        "caf\u{00e9}.txt"
    );
    assert_eq!(MultipartPlugin::sanitize_filename("a\x7fb.txt"), "ab.txt");

    assert_eq!(MultipartPlugin::sniff_magic_mime(&[0x89, 0x00]), None);
    assert_eq!(MultipartPlugin::sniff_magic_mime(&[0xff, 0x00]), None);
    assert_eq!(MultipartPlugin::sniff_magic_mime(b"GIF99z"), None);
    assert_eq!(MultipartPlugin::sniff_magic_mime(b"RIFF1234"), None);
    assert_eq!(MultipartPlugin::sniff_magic_mime(b"RXXX1234WEBP"), None);
    assert_eq!(MultipartPlugin::sniff_magic_mime(b"RIFF1234AVI "), None);
    assert_eq!(MultipartPlugin::sniff_magic_mime(b"%NOT"), None);
    assert_eq!(MultipartPlugin::sniff_magic_mime(b"PK\x00\x00"), None);
    assert_eq!(MultipartPlugin::sniff_magic_mime(&[0x1f, 0x00]), None);

    let mut cfg: MultipartConfig = MultipartConfig::default();
    cfg.set_allowed_mime_prefixes(vec!["image/".to_owned()]);
    let plugin: MultipartPlugin = MultipartPlugin::new(cfg);
    let empty_mime_body: &[u8] = b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\nContent-Type: \r\n\r\nhello\r\n--B--";
    assert_eq!(
        plugin.parse_bytes("multipart/form-data; boundary=B", empty_mime_body),
        Err(MultipartError::DisallowedMime)
    );
    let text_mime_body: &[u8] = b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--B--";
    assert_eq!(
        plugin.parse_bytes("multipart/form-data; boundary=B", text_mime_body),
        Err(MultipartError::DisallowedMime)
    );

    let lf_body: &[u8] = b"--B\r\n\nX-Nineteen-Header-X: v\nX-Twelve-Len: v\nContent-Disposition: form-data; name=\"f\"\r\n\r\nval\r\n--B--";
    let parsed: ParsedMultipart = plugin
        .parse_bytes("multipart/form-data; boundary=B", lf_body)
        .unwrap();
    assert_eq!(parsed.field("f"), Some("val"));
    let mut big_hdrs: RequestHeaders = RequestHeaders::default();
    for i in 0..20usize {
        big_hdrs.insert(format!("x-h-{i}"), VecDeque::from(["v".to_owned()]));
    }
    assert!(find_content_type_header(&big_hdrs).is_none());
    big_hdrs.insert(
        CONTENT_TYPE.to_owned(),
        VecDeque::from(["multipart/form-data; boundary=B".to_owned()]),
    );
    assert_eq!(
        find_content_type_header(&big_hdrs),
        Some("multipart/form-data; boundary=B")
    );
    let mut small_hdrs: RequestHeaders = RequestHeaders::default();
    small_hdrs.insert(
        "x".repeat(CONTENT_TYPE.len()),
        VecDeque::from(["v".to_owned()]),
    );
    assert!(find_content_type_header(&small_hdrs).is_none());
    let mut ctx_small: Context = Context::default();
    ctx_small.get_mut_attributes().insert(
        "a".repeat(ATTR_PARSED_MULTIPART_MAP_KEY.len()),
        Arc::new(1u8),
    );
    ctx_small.get_mut_attributes().insert(
        "b".repeat(ATTR_MULTIPART_REJECT_MAP_KEY.len()),
        Arc::new(1u8),
    );
    assert!(take_multipart_reject(&mut ctx_small).is_none());
    put_parsed_multipart(&mut ctx_small, parsed.clone());
    put_parsed_multipart(&mut ctx_small, parsed.clone());
    let shared_mp: ArcAnySendSync = Arc::clone(
        ctx_small
            .get_attributes()
            .get(ATTR_PARSED_MULTIPART_MAP_KEY)
            .unwrap(),
    );
    put_parsed_multipart(&mut ctx_small, parsed.clone());
    drop(shared_mp);
    stash_multipart_reject(&mut ctx_small, REJECT_CODE_TOO_LARGE);
    stash_multipart_reject(&mut ctx_small, REJECT_CODE_BAD_REQUEST);
    assert_eq!(
        take_multipart_reject(&mut ctx_small),
        Some(REJECT_CODE_BAD_REQUEST)
    );
    assert!(take_multipart_reject(&mut ctx_small).is_none());
    let mut ctx_big: Context = Context::default();
    for i in 0..20usize {
        ctx_big.set_attribute(format!("k_{i}"), i);
    }
    assert!(take_multipart_reject(&mut ctx_big).is_none());
    put_parsed_multipart(&mut ctx_big, parsed.clone());
    put_parsed_multipart(&mut ctx_big, parsed);
    stash_multipart_reject(&mut ctx_big, REJECT_CODE_DISALLOWED_MIME);
    stash_multipart_reject(&mut ctx_big, REJECT_CODE_TOO_LARGE);
    assert_eq!(
        take_multipart_reject(&mut ctx_big),
        Some(REJECT_CODE_TOO_LARGE)
    );
    let mime_len_plugin: MultipartPlugin = MultipartPlugin::new(
        MultipartConfig::default()
            .with_allowed_mime_prefixes(["image/png", "image/x-very-long-custom-format"]),
    );
    let jpg_body: &[u8] =
        b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.jpg\"\r\nContent-Type: image/jpg\r\n\r\nhello\r\n--B--\r\n";
    assert_eq!(
        mime_len_plugin.parse_bytes("multipart/form-data; boundary=B", jpg_body),
        Err(MultipartError::DisallowedMime)
    );
}
