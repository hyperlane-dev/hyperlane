use super::*;

fn make_temp_dir(tag: &str) -> TempDirGuard {
    let dir: PathBuf = temp_dir().join(format!("hyperlane-static-test-{}-{}", process::id(), tag));
    let _: io::Result<()> = remove_dir_all(&dir);
    create_dir_all(&dir).unwrap();
    TempDirGuard { path: dir }
}

async fn make_loopback_stream() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(addr), listener.accept());
    let client: TcpStream = client_res.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    drop(listener);
    let stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    (stream, client)
}

#[tokio::test]
async fn test_static_files_cache_etag_range_sidecar_and_traversal_defense() {
    let dir: PathBuf = temp_dir().join(format!("hyperlane-static-test-{}", process::id()));
    let _: io::Result<()> = remove_dir_all(&dir);
    create_dir_all(&dir).unwrap();
    write(dir.join("app.js"), b"console.log('hyperlane');").unwrap();
    write(dir.join("app.js.br"), b"BROTLI_PAYLOAD").unwrap();
    write(dir.join(".env"), b"SECRET=1").unwrap();
    let cfg: StaticFilesConfig = StaticFilesConfig::new(&dir).with_mount_prefix("/assets");
    let runtime: StaticFilesRuntime = StaticFilesRuntime::new(cfg).unwrap();
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_method(Method::Get)
        .set_path("/assets/app.js".to_owned());
    assert!(runtime.serve_context(&mut ctx).await);
    assert_eq!(ctx.get_response().get_status_code(), HttpStatus::Ok.code());
    assert_eq!(
        ctx.get_response().get_body().as_slice(),
        b"console.log('hyperlane');"
    );
    assert!(
        ctx.get_response()
            .try_get_header_back(CONTENT_TYPE)
            .unwrap()
            .contains("javascript")
    );
    assert!(runtime.cached_bytes() >= 25usize);
    let etag: String = ctx.get_response().try_get_header_back(ETAG).unwrap();
    let mut inm_ctx: Context = Context::default();
    inm_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/assets/app.js".to_owned());
    inm_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(IF_NONE_MATCH.to_owned(), VecDeque::from([etag]));
    assert!(runtime.serve_context(&mut inm_ctx).await);
    assert_eq!(
        inm_ctx.get_response().get_status_code(),
        HttpStatus::NotModified.code()
    );
    assert!(inm_ctx.get_response().get_body().is_empty());
    let mut range_ctx: Context = Context::default();
    range_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/assets/app.js".to_owned());
    range_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(RANGE.to_owned(), VecDeque::from(["bytes=0-6".to_owned()]));
    assert!(runtime.serve_context(&mut range_ctx).await);
    assert_eq!(
        range_ctx.get_response().get_status_code(),
        HttpStatus::PartialContent.code()
    );
    assert_eq!(range_ctx.get_response().get_body().as_slice(), b"console");
    assert_eq!(
        range_ctx
            .get_response()
            .try_get_header_back(CONTENT_RANGE)
            .as_deref(),
        Some("bytes 0-6/25")
    );
    let mut br_ctx: Context = Context::default();
    br_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/assets/app.js".to_owned());
    br_ctx.get_mut_request().get_mut_headers().insert(
        ACCEPT_ENCODING.to_owned(),
        VecDeque::from(["gzip, br".to_owned()]),
    );
    assert!(runtime.serve_context(&mut br_ctx).await);
    assert_eq!(
        br_ctx
            .get_response()
            .try_get_header_back(CONTENT_ENCODING)
            .as_deref(),
        Some("br")
    );
    assert_eq!(
        br_ctx.get_response().get_body().as_slice(),
        b"BROTLI_PAYLOAD"
    );
    let mut trav_ctx: Context = Context::default();
    trav_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/assets/%2e%2e/etc/passwd".to_owned());
    assert!(!runtime.serve_context(&mut trav_ctx).await);
    let mut dot_ctx: Context = Context::default();
    dot_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/assets/.env".to_owned());
    assert!(!runtime.serve_context(&mut dot_ctx).await);
    let _: io::Result<()> = remove_dir_all(&dir);
}

#[test]
fn test_resolve_safe_path_and_join_validated_safe_path() {
    let root: &Path = Path::new("/srv/www");
    assert_eq!(
        StaticFilesPlugin::resolve_safe_path(root, "", false),
        Some(root.to_path_buf())
    );
    assert_eq!(
        StaticFilesPlugin::resolve_safe_path(root, "///", false),
        Some(root.to_path_buf())
    );
    assert_eq!(
        StaticFilesPlugin::resolve_safe_path(root, "/app.js", false),
        Some(root.join("app.js"))
    );
    assert_eq!(
        StaticFilesPlugin::resolve_safe_path(root, "/./sub//file.txt", false),
        Some(root.join("sub").join("file.txt"))
    );
    assert_eq!(
        StaticFilesPlugin::resolve_safe_path(root, "/../etc/passwd", false),
        None
    );
    assert_eq!(
        StaticFilesPlugin::resolve_safe_path(root, "/.env", false),
        None
    );
    assert_eq!(
        StaticFilesPlugin::resolve_safe_path(root, "/.env", true),
        Some(root.join(".env"))
    );
    assert_eq!(
        StaticFilesPlugin::resolve_safe_path(root, "/a\0b", false),
        None
    );
    assert_eq!(
        StaticFilesPlugin::resolve_safe_path(root, "/a\\b", false),
        None
    );
    assert_eq!(
        StaticFilesPlugin::resolve_safe_path(root, "/a%20b/c.txt", false),
        Some(root.join("a b/c.txt"))
    );
    assert_eq!(
        join_validated_safe_path(root, "", false, false),
        Some(root.to_path_buf())
    );
    assert_eq!(
        join_validated_safe_path(root, "a/b", false, false),
        Some(root.join("a/b"))
    );
    assert_eq!(
        join_validated_safe_path(root, "./a//b", true, false),
        Some(root.join("a").join("b"))
    );
    assert_eq!(join_validated_safe_path(root, ".env", true, false), None);
    assert_eq!(
        join_validated_safe_path(root, ".env", true, true),
        Some(root.join(".env"))
    );
    assert_eq!(join_validated_safe_path(root, "../x", true, true), None);
    assert_eq!(join_validated_safe_path(root, "/abs", true, true), None);
}

#[test]
fn test_mime_for_path_and_fast_web_mime() {
    assert_eq!(
        StaticFilesPlugin::mime_for_path(Path::new("README")),
        APPLICATION_OCTET_STREAM
    );
    assert_eq!(
        StaticFilesPlugin::mime_for_path(Path::new("///")),
        APPLICATION_OCTET_STREAM
    );
    assert_eq!(
        StaticFilesPlugin::mime_for_path(Path::new("dir/file")),
        APPLICATION_OCTET_STREAM
    );
    assert_eq!(
        StaticFilesPlugin::mime_for_path(Path::new("dir/a.js/")),
        APPLICATION_JAVASCRIPT
    );
    assert_eq!(
        StaticFilesPlugin::mime_for_path(Path::new(".gitignore")),
        APPLICATION_OCTET_STREAM
    );
    assert_eq!(
        StaticFilesPlugin::mime_for_path(Path::new("dir/.env")),
        APPLICATION_OCTET_STREAM
    );
    assert_eq!(
        StaticFilesPlugin::mime_for_path(Path::new(OsStr::from_bytes(b"a.\xff"))),
        APPLICATION_OCTET_STREAM
    );
    assert_eq!(
        StaticFilesPlugin::mime_for_path(Path::new("trailing.")),
        APPLICATION_OCTET_STREAM
    );
    let fast_cases: [(&str, &str); 23] = [
        ("a.js", APPLICATION_JAVASCRIPT),
        ("a.JS", APPLICATION_JAVASCRIPT),
        ("a.css", TEXT_CSS),
        ("a.png", IMAGE_PNG),
        ("a.jpg", IMAGE_JPEG),
        ("a.svg", IMAGE_SVG_XML),
        ("a.gif", IMAGE_GIF),
        ("a.ico", IMAGE_X_ICON),
        ("a.htm", TEXT_HTML),
        ("a.txt", TEXT_PLAIN),
        ("a.xml", APPLICATION_XML),
        ("a.pdf", APPLICATION_PDF),
        ("a.ttf", FONT_TTF),
        ("a.otf", FONT_OTF),
        ("a.mp4", VIDEO_MP4),
        ("a.mp3", AUDIO_MPEG),
        ("a.html", TEXT_HTML),
        ("a.json", APPLICATION_JSON),
        ("a.wasm", APPLICATION_WASM),
        ("a.webp", IMAGE_WEBP),
        ("a.jpeg", IMAGE_JPEG),
        ("a.woff", FONT_WOFF),
        ("a.webm", VIDEO_WEBM),
    ];
    for (name, expected) in fast_cases {
        assert_eq!(StaticFilesPlugin::mime_for_path(Path::new(name)), expected);
    }
    assert_eq!(
        StaticFilesPlugin::mime_for_path(Path::new("a.woff2")),
        FONT_WOFF2
    );
    assert_eq!(fast_web_mime(b"rs"), None);
    assert_eq!(fast_web_mime(b"jx"), None);
    assert_eq!(fast_web_mime(b"bmp"), None);
    assert_eq!(fast_web_mime(b"mp\x14"), None);
    assert_eq!(fast_web_mime(b"mp\x13"), None);
    assert_eq!(fast_web_mime(b"atom"), None);
    assert_eq!(fast_web_mime(b"woff9"), None);
    assert_eq!(fast_web_mime(b"hello"), None);
    assert_eq!(fast_web_mime(b"c"), None);
    assert_eq!(fast_web_mime(b"custom"), None);
    let bmp_lower: &str = StaticFilesPlugin::mime_for_path(Path::new("a.bmp"));
    assert_ne!(bmp_lower, APPLICATION_OCTET_STREAM);
    let bmp_upper: &str = StaticFilesPlugin::mime_for_path(Path::new("a.BMP"));
    assert_eq!(bmp_upper, bmp_lower);
    let unknown_lower: &str = StaticFilesPlugin::mime_for_path(Path::new("a.unknownextxyz"));
    assert_eq!(unknown_lower, APPLICATION_OCTET_STREAM);
    let unknown_long_upper: &str =
        StaticFilesPlugin::mime_for_path(Path::new("a.ABCDEFGHIJKLMNOPQRSTUVWXYZ12345"));
    assert_eq!(unknown_long_upper, APPLICATION_OCTET_STREAM);
}

#[test]
fn test_if_none_match_range_and_formatting_helpers() {
    assert!(StaticFilesPlugin::if_none_match_matches("*", "\"1-2\""));
    assert!(StaticFilesPlugin::if_none_match_matches(
        " \"1-2\" ",
        "\"1-2\""
    ));
    assert!(StaticFilesPlugin::if_none_match_matches(
        "\"a\", W/\"1-2\"",
        "\"1-2\""
    ));
    assert!(StaticFilesPlugin::if_none_match_matches(
        "\"a\", \"1-2\"",
        "\"1-2\""
    ));
    assert!(!StaticFilesPlugin::if_none_match_matches(
        "\"a\", \"b\"",
        "\"1-2\""
    ));
    assert_eq!(StaticFilesPlugin::parse_byte_range("bytes=0-1", 0), None);
    assert_eq!(StaticFilesPlugin::parse_byte_range("items=0-1", 10), None);
    assert_eq!(
        StaticFilesPlugin::parse_byte_range("bytes=0-1, 2-3", 10),
        None
    );
    assert_eq!(StaticFilesPlugin::parse_byte_range("bytes=0", 10), None);
    assert_eq!(
        StaticFilesPlugin::parse_byte_range("bytes=-4", 10),
        Some((6, 9))
    );
    assert_eq!(
        StaticFilesPlugin::parse_byte_range("bytes=-99", 10),
        Some((0, 9))
    );
    assert_eq!(StaticFilesPlugin::parse_byte_range("bytes=-0", 10), None);
    assert_eq!(StaticFilesPlugin::parse_byte_range("bytes=-abc", 10), None);
    assert_eq!(StaticFilesPlugin::parse_byte_range("bytes=abc-5", 10), None);
    assert_eq!(StaticFilesPlugin::parse_byte_range("bytes=10-12", 10), None);
    assert_eq!(
        StaticFilesPlugin::parse_byte_range("bytes=5-", 10),
        Some((5, 9))
    );
    assert_eq!(
        StaticFilesPlugin::parse_byte_range("bytes=2-99", 10),
        Some((2, 9))
    );
    assert_eq!(StaticFilesPlugin::parse_byte_range("bytes=2-abc", 10), None);
    assert_eq!(StaticFilesPlugin::parse_byte_range("bytes=7-3", 10), None);
    assert_eq!(
        StaticFilesPlugin::parse_byte_range("bytes=999999999999999999999999999-1", 10),
        None
    );
    assert_eq!(
        StaticFilesPlugin::parse_byte_range("bytes=0-999999999999999999999999999", 10),
        None
    );
    assert_eq!(
        StaticFilesPlugin::parse_byte_range("bytes=-999999999999999999999999999", 10),
        None
    );
    assert_eq!(StaticFilesPlugin::parse_byte_range("bytes=-", 10), None);
    assert_eq!(
        StaticFilesPlugin::parse_byte_range("bytes=  0 - 4 ", 10),
        Some((0, 4))
    );
    assert_eq!(
        StaticFilesPlugin::parse_byte_range("bytes=\t-4\t", 10),
        Some((6, 9))
    );
    assert_eq!(
        StaticFilesPlugin::parse_byte_range(" \tbytes=0-4\t ", 10),
        Some((0, 4))
    );
    assert_eq!(StaticFilesPlugin::parse_byte_range("   ", 10), None);
    assert_eq!(StaticFilesPlugin::parse_byte_range("bytes=", 10), None);
    let mut hex_buf: [u8; 32] = [0u8; 32];
    let pos0: usize = write_hex_u64_compact(0, &mut hex_buf, 0);
    assert_eq!(&hex_buf[..pos0], b"0");
    let pos1: usize = write_hex_u64_compact(0x1a2b, &mut hex_buf, 0);
    assert_eq!(&hex_buf[..pos1], b"1a2b");
    assert_eq!(compute_file_etag(0, 0), "\"0-0\"");
    let mut cr_buf: [u8; CONTENT_RANGE_STACK_CAP] = [0u8; CONTENT_RANGE_STACK_CAP];
    assert_eq!(
        format_content_range_stack(0, 9, 123, &mut cr_buf),
        "bytes 0-9/123"
    );
    assert_eq!(
        format_content_range_stack(12, 34, 1234, &mut cr_buf),
        "bytes 12-34/1234"
    );
    assert_eq!(
        format_unsatisfiable_range_stack(12345, &mut cr_buf),
        "bytes */12345"
    );
}

#[test]
fn test_percent_decode_scan_and_accept_encoding_helpers() {
    assert_eq!(hex_nibble(b'0'), Some(0));
    assert_eq!(hex_nibble(b'a'), Some(10));
    assert_eq!(hex_nibble(b'F'), Some(15));
    assert_eq!(hex_nibble(b'g'), None);
    assert_eq!(percent_decode_path("a\0b"), None);
    assert_eq!(percent_decode_path("a\\b"), None);
    assert_eq!(percent_decode_path("a%2"), None);
    assert_eq!(percent_decode_path("a%"), None);
    assert_eq!(percent_decode_path("a%zz"), None);
    assert_eq!(percent_decode_path("a%2z"), None);
    assert_eq!(percent_decode_path("a%00b"), None);
    assert_eq!(percent_decode_path("a%5cb"), None);
    assert_eq!(percent_decode_path("%ff"), None);
    assert_eq!(percent_decode_path("a%20b"), Some("a b".to_owned()));
    assert_eq!(scan_decoded_segments(b"", false), Some(false));
    assert_eq!(scan_decoded_segments(b"a/", false), Some(false));
    assert_eq!(scan_decoded_segments(b"a//b", false), Some(true));
    assert_eq!(scan_decoded_segments(b"./a", false), Some(true));
    assert_eq!(scan_decoded_segments(b"a/b", false), Some(false));
    assert_eq!(scan_decoded_segments(b"ab/cd", false), Some(false));
    assert_eq!(scan_decoded_segments(b"../a", false), None);
    assert_eq!(scan_decoded_segments(b".a", false), None);
    assert_eq!(scan_decoded_segments(b".a", true), Some(false));
    assert_eq!(scan_decoded_segments(b".env", false), None);
    assert_eq!(scan_decoded_segments(b".env", true), Some(false));
    assert_eq!(
        validate_and_decode_relative_with_special("///", false),
        Some((Cow::Borrowed(""), false))
    );
    assert_eq!(
        validate_and_decode_relative_with_special("a\0b", false),
        None
    );
    assert_eq!(
        validate_and_decode_relative_with_special("a\\b", false),
        None
    );
    assert_eq!(
        validate_and_decode_relative_with_special("a%20b", false),
        Some((Cow::Owned("a b".to_owned()), false))
    );
    assert_eq!(
        validate_and_decode_relative_with_special("a//b", false),
        Some((Cow::Borrowed("a//b"), true))
    );
    assert_eq!(
        validate_and_decode_relative_with_special("a/", false),
        Some((Cow::Borrowed("a/"), false))
    );
    assert_eq!(
        validate_and_decode_relative_with_special("./a", false),
        Some((Cow::Borrowed("./a"), true))
    );
    assert_eq!(
        validate_and_decode_relative_with_special("a/b", false),
        Some((Cow::Borrowed("a/b"), false))
    );
    assert_eq!(
        validate_and_decode_relative_with_special("ab", false),
        Some((Cow::Borrowed("ab"), false))
    );
    assert_eq!(
        validate_and_decode_relative_with_special("../a", false),
        None
    );
    assert_eq!(
        validate_and_decode_relative_with_special(".a", true),
        Some((Cow::Borrowed(".a"), false))
    );
    assert_eq!(
        validate_and_decode_relative_with_special(".env", false),
        None
    );
    assert_eq!(
        validate_and_decode_relative("/sub/a.js", false),
        Some(Cow::Borrowed("sub/a.js"))
    );
    assert_eq!(validate_and_decode_relative("/../a.js", false), None);
    assert_eq!(accept_encoding_mask(""), 0);
    assert_eq!(accept_encoding_mask("br"), ENCODING_MASK_BR);
    assert_eq!(accept_encoding_mask("gzip"), ENCODING_MASK_GZIP);
    assert_eq!(accept_encoding_mask("deflate"), 0);
    assert_eq!(
        accept_encoding_mask("br, gzip, deflate"),
        ENCODING_MASK_BR | ENCODING_MASK_GZIP
    );
    assert_eq!(accept_encoding_mask("br;q=1.0"), ENCODING_MASK_BR);
    assert_eq!(accept_encoding_mask("br;q=0"), 0);
    assert_eq!(accept_encoding_mask("gzip;Q=0.0"), 0);
    assert_eq!(
        accept_encoding_mask("gzip;foo=bar;q=0.8"),
        ENCODING_MASK_GZIP
    );
    assert_eq!(accept_encoding_mask("deflate;q=1.0"), 0);
}

#[test]
fn test_fx_hasher_wire_splicing_and_cached_file_wire_variants() {
    let mut hasher: FxHasher = FxHasher::default();
    let sample: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    for len in 0..=sample.len() {
        hasher.write(&sample[..len]);
    }
    hasher.write_u8(0x55);
    assert_ne!(hasher.finish(), 0);
    let conflicting_names: [&str; 7] = [
        CONTENT_TYPE,
        ETAG,
        ACCEPT_RANGES,
        CACHE_CONTROL,
        CONTENT_ENCODING,
        VARY,
        CONTENT_LENGTH_LOWER,
    ];
    for name in conflicting_names {
        let mut hdrs: ResponseHeaders = ResponseHeaders::default();
        let _: Option<VecDeque<String>> =
            hdrs.insert(name.to_owned(), VecDeque::from(["v".to_owned()]));
        assert!(has_conflicting_static_headers(&hdrs));
    }
    let mut safe_hdrs: ResponseHeaders = ResponseHeaders::default();
    let _: Option<VecDeque<String>> = safe_hdrs.insert(
        "x-custom".to_owned(),
        VecDeque::from(["val1".to_owned(), "val2".to_owned()]),
    );
    assert!(!has_conflicting_static_headers(&safe_hdrs));
    assert!(splice_extra_headers_into_wire(b"BAD", STATIC_WIRE_STATUS_200, &safe_hdrs).is_none());
    let mut bad_hdrs: ResponseHeaders = ResponseHeaders::default();
    let _: Option<VecDeque<String>> =
        bad_hdrs.insert(ETAG.to_owned(), VecDeque::from(["\"1\"".to_owned()]));
    let raw_file: CachedFile = CachedFile {
        bytes: Arc::from(b"hello".as_slice()),
        etag: "\"5-1\"".to_owned(),
        content_type: TEXT_PLAIN,
        content_encoding: None,
        wire_ok: OnceLock::new(),
        wire_head: OnceLock::new(),
        wire_304: OnceLock::new(),
    };
    let wire_ok: &[u8] = raw_file.get_wire_ok("");
    assert!(splice_extra_headers_into_wire(wire_ok, STATIC_WIRE_STATUS_200, &bad_hdrs).is_none());
    let spliced: Vec<u8> =
        splice_extra_headers_into_wire(wire_ok, STATIC_WIRE_STATUS_200, &safe_hdrs).unwrap();
    let spliced_str: &str = from_utf8(&spliced).unwrap();
    assert!(spliced_str.contains("x-custom: val1\r\n"));
    assert!(spliced_str.contains("x-custom: val2\r\n"));
    let br_file: CachedFile = CachedFile {
        bytes: Arc::from(b"compressed".as_slice()),
        etag: "\"a-1\"".to_owned(),
        content_type: TEXT_PLAIN,
        content_encoding: Some(ENCODING_BR),
        wire_ok: OnceLock::new(),
        wire_head: OnceLock::new(),
        wire_304: OnceLock::new(),
    };
    let br_ok: &[u8] = br_file.get_wire_ok(DEFAULT_STATIC_CACHE_CONTROL);
    let br_head: &[u8] = br_file.get_wire_head(DEFAULT_STATIC_CACHE_CONTROL);
    let br_304: &[u8] = br_file.get_wire_304(DEFAULT_STATIC_CACHE_CONTROL);
    assert!(br_ok.starts_with(b"HTTP/1.1 200 OK"));
    assert!(
        String::from_utf8_lossy(br_head)
            .to_ascii_lowercase()
            .contains("content-encoding:br")
    );
    assert!(br_head.starts_with(b"HTTP/1.1 200 OK"));
    assert!(br_304.starts_with(b"HTTP/1.1 304"));
}

#[test]
fn test_disk_loading_sidecars_symlinks_and_uncached_variants() {
    let root_guard: TempDirGuard = make_temp_dir("disk-root");
    let out_guard: TempDirGuard = make_temp_dir("disk-out");
    let root: PathBuf = canonicalize(&root_guard.path).unwrap();
    let outside: PathBuf = canonicalize(&out_guard.path).unwrap();
    create_dir_all(root.join("sub")).unwrap();
    write(root.join("index.html"), b"<h1>root</h1>").unwrap();
    write(root.join("sub/index.html"), b"<h1>sub</h1>").unwrap();
    write(root.join("hello.txt"), b"hello").unwrap();
    write(root.join("hello.txt.br"), b"hello-br").unwrap();
    write(root.join("hello.txt.gz"), b"hello-gz").unwrap();
    write(root.join("only_gz.txt"), b"only-gz-raw").unwrap();
    write(root.join("only_gz.txt.gz"), b"only-gz-bin").unwrap();
    write(root.join("plain.txt"), b"plain").unwrap();
    write(outside.join("secret.txt"), b"secret").unwrap();
    symlink(outside.join("secret.txt"), root.join("escape.txt")).unwrap();
    write(root.join("bad_sidecar.txt"), b"base").unwrap();
    symlink(outside.join("secret.txt"), root.join("bad_sidecar.txt.br")).unwrap();
    assert!(read_disk_file_sync(&root, TEXT_PLAIN, None).is_none());
    assert!(read_disk_file_sync(&root.join("missing.txt"), TEXT_PLAIN, None).is_none());
    assert!(
        load_sidecar_sync(
            &root,
            &root.join("bad_sidecar.txt"),
            SIDECAR_BR_EXT,
            TEXT_PLAIN,
            ENCODING_BR,
        )
        .is_none()
    );
    let dir_entry: CachedRouteEntry = load_route_entry_sync(
        &root,
        &root.join("sub"),
        DEFAULT_STATIC_INDEX_FILE,
        None,
        false,
        true,
        0,
    )
    .unwrap();
    assert_eq!(dir_entry.raw.bytes.as_ref(), b"<h1>sub</h1>");
    assert!(dir_entry.br.is_none());
    assert!(dir_entry.gz.is_none());
    let spa_entry: CachedRouteEntry = load_route_entry_sync(
        &root,
        &root.join("nonexistent-spa-route"),
        DEFAULT_STATIC_INDEX_FILE,
        Some("index.html"),
        false,
        true,
        0,
    )
    .unwrap();
    assert_eq!(spa_entry.raw.bytes.as_ref(), b"<h1>root</h1>");
    assert!(
        load_route_entry_sync(
            &root,
            &root.join("nonexistent"),
            DEFAULT_STATIC_INDEX_FILE,
            None,
            false,
            true,
            0,
        )
        .is_none()
    );
    assert!(
        load_route_entry_sync(
            &root,
            Path::new("/dev/null"),
            DEFAULT_STATIC_INDEX_FILE,
            None,
            false,
            true,
            0,
        )
        .is_none()
    );
    assert!(
        load_route_entry_sync(
            &root,
            &root.join("escape.txt"),
            DEFAULT_STATIC_INDEX_FILE,
            None,
            false,
            true,
            0,
        )
        .is_none()
    );
    let uncached_br: CachedRouteEntry = load_route_entry_sync(
        &root,
        &root.join("hello.txt"),
        DEFAULT_STATIC_INDEX_FILE,
        None,
        true,
        false,
        ENCODING_MASK_BR,
    )
    .unwrap();
    assert_eq!(uncached_br.raw.bytes.as_ref(), b"hello-br");
    let uncached_gz: CachedRouteEntry = load_route_entry_sync(
        &root,
        &root.join("only_gz.txt"),
        DEFAULT_STATIC_INDEX_FILE,
        None,
        true,
        false,
        ENCODING_MASK_BR | ENCODING_MASK_GZIP,
    )
    .unwrap();
    assert_eq!(uncached_gz.raw.bytes.as_ref(), b"only-gz-bin");
    let uncached_raw_fallback: CachedRouteEntry = load_route_entry_sync(
        &root,
        &root.join("plain.txt"),
        DEFAULT_STATIC_INDEX_FILE,
        None,
        true,
        false,
        ENCODING_MASK_BR | ENCODING_MASK_GZIP,
    )
    .unwrap();
    assert_eq!(uncached_raw_fallback.raw.bytes.as_ref(), b"plain");
    let uncached_no_precomp: CachedRouteEntry = load_route_entry_sync(
        &root,
        &root.join("hello.txt"),
        DEFAULT_STATIC_INDEX_FILE,
        None,
        false,
        false,
        ENCODING_MASK_BR | ENCODING_MASK_GZIP,
    )
    .unwrap();
    assert_eq!(uncached_no_precomp.raw.bytes.as_ref(), b"hello");
    let uncached_mask_zero: CachedRouteEntry = load_route_entry_sync(
        &root,
        &root.join("hello.txt"),
        DEFAULT_STATIC_INDEX_FILE,
        None,
        true,
        false,
        0,
    )
    .unwrap();
    assert_eq!(uncached_mask_zero.raw.bytes.as_ref(), b"hello");
}

#[tokio::test]
async fn test_runtime_config_cache_negative_singleflight_and_poison() {
    let dir_guard: TempDirGuard = make_temp_dir("rt");
    write(dir_guard.path.join("index.html"), b"<html>ok</html>").unwrap();
    write(dir_guard.path.join("a.txt"), b"0123456789").unwrap();
    write(dir_guard.path.join("a.txt.gz"), b"GZIP_DATA").unwrap();
    write(dir_guard.path.join("b.txt"), b"BBBBBBBBBB").unwrap();
    write(dir_guard.path.join("c.txt"), b"CCCCCCCCCC").unwrap();
    write(dir_guard.path.join("d.txt"), b"DDDDDDDDDD").unwrap();
    write(dir_guard.path.join("sf-pos.txt"), b"SF_POS").unwrap();
    write(dir_guard.path.join("sf-retry.txt"), b"SF_RETRY").unwrap();
    write(dir_guard.path.join("big.txt"), b"0123456789ABCDEF").unwrap();
    assert!(StaticFilesRuntime::new(StaticFilesConfig::new(dir_guard.path.join("nope"))).is_err());
    let cfg_empty: StaticFilesConfig = StaticFilesConfig::new(&dir_guard.path)
        .with_mount_prefix("   ")
        .with_spa_fallback("index.html")
        .with_cache_control("")
        .with_serve_precompressed(false);
    let rt_empty: StaticFilesRuntime = StaticFilesRuntime::new(cfg_empty).unwrap();
    assert_eq!(rt_empty.get_config().get_cache_control(), "");
    assert_eq!(rt_empty.strip_mount("/a.txt"), Some("/a.txt"));
    let cfg_slash: StaticFilesConfig =
        StaticFilesConfig::new(&dir_guard.path).with_mount_prefix("/");
    let rt_slash: StaticFilesRuntime = StaticFilesRuntime::new(cfg_slash).unwrap();
    assert_eq!(rt_slash.strip_mount("/a.txt"), Some("/a.txt"));
    let cfg_noslash: StaticFilesConfig =
        StaticFilesConfig::new(&dir_guard.path).with_mount_prefix("assets/");
    let rt_noslash: StaticFilesRuntime = StaticFilesRuntime::new(cfg_noslash).unwrap();
    assert_eq!(rt_noslash.strip_mount("/assets"), Some(""));
    assert_eq!(rt_noslash.strip_mount("/assets/a.txt"), Some("/a.txt"));
    assert_eq!(rt_noslash.strip_mount("/assets2/a.txt"), None);
    assert_eq!(rt_noslash.strip_mount("/other"), None);
    let mut uncached_cfg: StaticFilesConfig = StaticFilesConfig::new(&dir_guard.path)
        .with_mount_prefix("/s")
        .with_serve_precompressed(false);
    uncached_cfg.set_max_cache_bytes(0);
    let rt_uncached: StaticFilesRuntime = StaticFilesRuntime::new(uncached_cfg).unwrap();
    let mut head_ctx: Context = Context::default();
    head_ctx
        .get_mut_request()
        .set_method(Method::Head)
        .set_path("/s/a.txt".to_owned());
    assert!(rt_uncached.serve_context(&mut head_ctx).await);
    assert!(head_ctx.get_response().get_body().is_empty());
    let mut post_ctx: Context = Context::default();
    post_ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/s/a.txt".to_owned());
    assert!(!rt_uncached.serve_context(&mut post_ctx).await);
    assert!(rt_uncached.is_bypassed_sync(post_ctx.get_request()));
    assert!(!rt_uncached.is_bypassed_sync(head_ctx.get_request()));
    let mut miss_uncached_ctx: Context = Context::default();
    miss_uncached_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/s/missing.txt".to_owned());
    assert!(!rt_uncached.serve_context(&mut miss_uncached_ctx).await);
    let mut capped_cfg: StaticFilesConfig =
        StaticFilesConfig::new(&dir_guard.path).with_mount_prefix("/s");
    capped_cfg.set_max_file_cache_bytes(12);
    capped_cfg.set_max_cache_bytes(22);
    let rt_cap: StaticFilesRuntime = StaticFilesRuntime::new(capped_cfg).unwrap();
    let mut gz_ctx: Context = Context::default();
    gz_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/s/a.txt".to_owned());
    gz_ctx.get_mut_request().get_mut_headers().insert(
        ACCEPT_ENCODING.to_owned(),
        VecDeque::from(["br, gzip".to_owned()]),
    );
    assert!(rt_cap.serve_context(&mut gz_ctx).await);
    assert_eq!(gz_ctx.get_response().get_body().as_slice(), b"GZIP_DATA");
    let mut hit_raw_ctx: Context = Context::default();
    hit_raw_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/s/a.txt".to_owned());
    hit_raw_ctx.get_mut_request().get_mut_headers().insert(
        ACCEPT_ENCODING.to_owned(),
        VecDeque::from(["br".to_owned()]),
    );
    assert!(rt_cap.serve_context(&mut hit_raw_ctx).await);
    assert_eq!(
        hit_raw_ctx.get_response().get_body().as_slice(),
        b"0123456789"
    );
    let mut big_ctx: Context = Context::default();
    big_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/s/big.txt".to_owned());
    assert!(rt_cap.serve_context(&mut big_ctx).await);
    let mut b_ctx: Context = Context::default();
    b_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/s/b.txt".to_owned());
    assert!(rt_cap.serve_context(&mut b_ctx).await);
    let mut no_gz_cfg: StaticFilesConfig = StaticFilesConfig::new(&dir_guard.path)
        .with_mount_prefix("/s")
        .with_cache_control("");
    let rt_main: StaticFilesRuntime = StaticFilesRuntime::new(no_gz_cfg.clone()).unwrap();
    let mut head_range_ctx: Context = Context::default();
    head_range_ctx
        .get_mut_request()
        .set_method(Method::Head)
        .set_path("/s/b.txt".to_owned());
    head_range_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(RANGE.to_owned(), VecDeque::from(["bytes=0-3".to_owned()]));
    assert!(rt_main.serve_context(&mut head_range_ctx).await);
    assert_eq!(
        head_range_ctx.get_response().get_status_code(),
        HttpStatus::PartialContent.code()
    );
    assert!(head_range_ctx.get_response().get_body().is_empty());
    let mut unsat_ctx: Context = Context::default();
    unsat_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/s/b.txt".to_owned());
    unsat_ctx.get_mut_request().get_mut_headers().insert(
        RANGE.to_owned(),
        VecDeque::from(["bytes=999-1000".to_owned()]),
    );
    assert!(rt_main.serve_context(&mut unsat_ctx).await);
    assert_eq!(
        unsat_ctx.get_response().get_status_code(),
        HttpStatus::RangeNotSatisfiable.code()
    );
    let mut miss_ctx: Context = Context::default();
    miss_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/s/no-such-file.txt".to_owned());
    assert!(!rt_main.is_bypassed_sync(miss_ctx.get_request()));
    assert!(!rt_main.serve_context(&mut miss_ctx).await);
    assert!(rt_main.is_bypassed_sync(miss_ctx.get_request()));
    assert!(!rt_main.serve_context(&mut miss_ctx).await);
    assert!(!rt_main.is_bypassed_sync(head_range_ctx.get_request()));
    let mut bad_mount_req: Request = Request::default();
    bad_mount_req
        .set_method(Method::Get)
        .set_path("/other/x".to_owned());
    assert!(rt_main.is_bypassed_sync(&bad_mount_req));
    let mut bad_path_req: Request = Request::default();
    bad_path_req
        .set_method(Method::Get)
        .set_path("/s/../x".to_owned());
    assert!(rt_main.is_bypassed_sync(&bad_path_req));
    let mut gz_miss_ctx: Context = Context::default();
    gz_miss_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/s/b.txt".to_owned());
    gz_miss_ctx.get_mut_request().get_mut_headers().insert(
        ACCEPT_ENCODING.to_owned(),
        VecDeque::from(["gzip".to_owned()]),
    );
    assert!(rt_main.serve_context(&mut gz_miss_ctx).await);
    let mut c_ctx: Context = Context::default();
    c_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/s/c.txt".to_owned());
    assert!(rt_main.serve_context(&mut c_ctx).await);
    let refresh_shard: usize = static_cache_shard_index("refresh-miss.txt");
    {
        let mut misses_guard: RwLockWriteGuard<'_, StaticMissShardMap> = rt_main.inner.cache_shards
            [refresh_shard]
            .misses
            .write()
            .unwrap();
        let expired: Instant = Instant::now() - Duration::from_secs(5);
        let _: Option<Instant> = misses_guard.insert("refresh-miss.txt".to_owned(), expired);
    }
    rt_main.inner.miss_count.fetch_add(1, Ordering::Relaxed);
    let mut refresh_ctx: Context = Context::default();
    refresh_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/s/refresh-miss.txt".to_owned());
    assert!(!rt_main.serve_context(&mut refresh_ctx).await);
    assert!(rt_main.is_bypassed_sync(refresh_ctx.get_request()));
    let revived_shard: usize = static_cache_shard_index("d.txt");
    {
        let mut misses_guard: RwLockWriteGuard<'_, StaticMissShardMap> = rt_main.inner.cache_shards
            [revived_shard]
            .misses
            .write()
            .unwrap();
        let expired: Instant = Instant::now() - Duration::from_secs(5);
        let _: Option<Instant> = misses_guard.insert("d.txt".to_owned(), expired);
    }
    rt_main.inner.miss_count.fetch_add(1, Ordering::Relaxed);
    let mut d_ctx: Context = Context::default();
    d_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/s/d.txt".to_owned());
    assert!(rt_main.serve_context(&mut d_ctx).await);
    let purge_shard: usize = static_cache_shard_index("after-purge-key.txt");
    {
        let mut misses_guard: RwLockWriteGuard<'_, StaticMissShardMap> = rt_main.inner.cache_shards
            [purge_shard]
            .misses
            .write()
            .unwrap();
        let expired: Instant = Instant::now() - Duration::from_secs(5);
        let _: Option<Instant> = misses_guard.insert("expired-key".to_owned(), expired);
    }
    rt_main
        .inner
        .miss_count
        .store(STATIC_MAX_NEGATIVE_ENTRIES, Ordering::Relaxed);
    let mut purge_ctx: Context = Context::default();
    purge_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/s/after-purge-key.txt".to_owned());
    assert!(!rt_main.serve_context(&mut purge_ctx).await);
    assert!(rt_main.is_bypassed_sync(purge_ctx.get_request()));
    rt_main
        .inner
        .miss_count
        .store(STATIC_MAX_NEGATIVE_ENTRIES, Ordering::Relaxed);
    let mut cap_ctx: Context = Context::default();
    cap_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/s/blocked-cap-key.txt".to_owned());
    assert!(!rt_main.serve_context(&mut cap_ctx).await);
    assert!(!rt_main.is_bypassed_sync(cap_ctx.get_request()));
    rt_main.inner.miss_count.store(0, Ordering::Relaxed);
    let sf_key_pos: &str = "sf-pos.txt";
    let sf_shard_pos: usize = static_cache_shard_index(sf_key_pos);
    let notify_pos: Arc<Notify> = Arc::new(Notify::new());
    {
        let mut inflight: MutexGuard<'_, StaticInFlightMap> = rt_main.inner.cache_shards
            [sf_shard_pos]
            .in_flight
            .lock()
            .unwrap();
        let _: Option<Arc<Notify>> =
            inflight.insert(sf_key_pos.to_owned(), Arc::clone(&notify_pos));
    }
    let rt_f1: StaticFilesRuntime = rt_main.clone();
    let f1: JoinHandle<bool> = tokio::spawn(async move {
        let mut ctx: Context = Context::default();
        ctx.get_mut_request()
            .set_method(Method::Get)
            .set_path("/s/sf-pos.txt".to_owned());
        rt_f1.serve_context(&mut ctx).await
    });
    sleep(Duration::from_millis(10)).await;
    {
        let entry: CachedRouteEntry = load_route_entry_sync(
            &rt_main.inner.canonical_root,
            &rt_main.inner.canonical_root.join(sf_key_pos),
            DEFAULT_STATIC_INDEX_FILE,
            None,
            false,
            true,
            0,
        )
        .unwrap();
        let mut map_guard: RwLockWriteGuard<'_, StaticCacheShardMap> = rt_main.inner.cache_shards
            [sf_shard_pos]
            .map
            .write()
            .unwrap();
        let _: Option<Arc<CachedRouteEntry>> =
            map_guard.insert(sf_key_pos.to_owned(), Arc::new(entry));
        let mut inflight: MutexGuard<'_, StaticInFlightMap> = rt_main.inner.cache_shards
            [sf_shard_pos]
            .in_flight
            .lock()
            .unwrap();
        let _: Option<Arc<Notify>> = inflight.remove(sf_key_pos);
    }
    notify_pos.notify_waiters();
    assert!(f1.await.unwrap());
    let sf_key_neg: &str = "sf-neg.txt";
    let sf_shard_neg: usize = static_cache_shard_index(sf_key_neg);
    let notify_neg: Arc<Notify> = Arc::new(Notify::new());
    {
        let mut inflight: MutexGuard<'_, StaticInFlightMap> = rt_main.inner.cache_shards
            [sf_shard_neg]
            .in_flight
            .lock()
            .unwrap();
        let _: Option<Arc<Notify>> =
            inflight.insert(sf_key_neg.to_owned(), Arc::clone(&notify_neg));
    }
    let rt_f2: StaticFilesRuntime = rt_main.clone();
    let f2: JoinHandle<bool> = tokio::spawn(async move {
        let mut ctx: Context = Context::default();
        ctx.get_mut_request()
            .set_method(Method::Get)
            .set_path("/s/sf-neg.txt".to_owned());
        rt_f2.serve_context(&mut ctx).await
    });
    sleep(Duration::from_millis(10)).await;
    {
        let mut misses_guard: RwLockWriteGuard<'_, StaticMissShardMap> = rt_main.inner.cache_shards
            [sf_shard_neg]
            .misses
            .write()
            .unwrap();
        let _: Option<Instant> = misses_guard.insert(
            sf_key_neg.to_owned(),
            Instant::now() + Duration::from_secs(10),
        );
        rt_main.inner.miss_count.fetch_add(1, Ordering::Relaxed);
        let mut inflight: MutexGuard<'_, StaticInFlightMap> = rt_main.inner.cache_shards
            [sf_shard_neg]
            .in_flight
            .lock()
            .unwrap();
        let _: Option<Arc<Notify>> = inflight.remove(sf_key_neg);
    }
    notify_neg.notify_waiters();
    assert!(!f2.await.unwrap());
    let sf_key_retry: &str = "sf-retry.txt";
    let sf_shard_retry: usize = static_cache_shard_index(sf_key_retry);
    let notify_retry: Arc<Notify> = Arc::new(Notify::new());
    {
        let mut inflight: MutexGuard<'_, StaticInFlightMap> = rt_main.inner.cache_shards
            [sf_shard_retry]
            .in_flight
            .lock()
            .unwrap();
        let _: Option<Arc<Notify>> =
            inflight.insert(sf_key_retry.to_owned(), Arc::clone(&notify_retry));
    }
    let rt_f3: StaticFilesRuntime = rt_main.clone();
    let f3: JoinHandle<bool> = tokio::spawn(async move {
        let mut ctx: Context = Context::default();
        ctx.get_mut_request()
            .set_method(Method::Get)
            .set_path("/s/sf-retry.txt".to_owned());
        rt_f3.serve_context(&mut ctx).await
    });
    sleep(Duration::from_millis(10)).await;
    {
        let mut inflight: MutexGuard<'_, StaticInFlightMap> = rt_main.inner.cache_shards
            [sf_shard_retry]
            .in_flight
            .lock()
            .unwrap();
        let _: Option<Arc<Notify>> = inflight.remove(sf_key_retry);
    }
    notify_retry.notify_waiters();
    assert!(f3.await.unwrap());
    {
        let guard_mismatch: StaticInFlightGuard<'_> = StaticInFlightGuard {
            in_flight: &rt_main.inner.cache_shards[0].in_flight,
            key: "not-present".to_owned(),
            notify: Arc::new(Notify::new()),
        };
        drop(guard_mismatch);
    }
    no_gz_cfg.set_max_cache_bytes(DEFAULT_STATIC_MAX_CACHE_BYTES);
    let rt_poison: StaticFilesRuntime = StaticFilesRuntime::new(no_gz_cfg).unwrap();
    let p_shard_a: usize = static_cache_shard_index("a.txt");
    let p_shard_m: usize = static_cache_shard_index("poison-miss.txt");
    let _: Result<(), Box<dyn Any + Send>> = catch_unwind(AssertUnwindSafe(|| {
        let _lock: RwLockWriteGuard<'_, StaticMissShardMap> = rt_poison.inner.cache_shards
            [p_shard_a]
            .misses
            .write()
            .unwrap();
        panic!("poison misses a");
    }));
    if p_shard_m != p_shard_a {
        let _: Result<(), Box<dyn Any + Send>> = catch_unwind(AssertUnwindSafe(|| {
            let _lock: RwLockWriteGuard<'_, StaticMissShardMap> = rt_poison.inner.cache_shards
                [p_shard_m]
                .misses
                .write()
                .unwrap();
            panic!("poison misses m");
        }));
    }
    rt_poison.inner.miss_count.store(1, Ordering::Relaxed);
    let mut pa_ctx: Context = Context::default();
    pa_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/s/a.txt".to_owned());
    assert!(!rt_poison.is_bypassed_sync(pa_ctx.get_request()));
    assert!(rt_poison.serve_context(&mut pa_ctx).await);
    let mut pm_ctx: Context = Context::default();
    pm_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/s/poison-miss.txt".to_owned());
    assert!(!rt_poison.serve_context(&mut pm_ctx).await);
    let p_shard_b: usize = static_cache_shard_index("b.txt");
    let _: Result<(), Box<dyn Any + Send>> = catch_unwind(AssertUnwindSafe(|| {
        let _lock: RwLockWriteGuard<'_, StaticCacheShardMap> =
            rt_poison.inner.cache_shards[p_shard_b].map.write().unwrap();
        panic!("poison map b");
    }));
    let mut pb_ctx: Context = Context::default();
    pb_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/s/b.txt".to_owned());
    assert!(rt_poison.serve_context(&mut pb_ctx).await);
    let _: Result<(), Box<dyn Any + Send>> = catch_unwind(AssertUnwindSafe(|| {
        let _lock: MutexGuard<'_, StaticInFlightMap> = rt_poison.inner.cache_shards[p_shard_b]
            .in_flight
            .lock()
            .unwrap();
        panic!("poison inflight b");
    }));
    assert!(!rt_poison.serve_context(&mut pb_ctx).await);
    let poisoned_guard: StaticInFlightGuard<'_> = StaticInFlightGuard {
        in_flight: &rt_poison.inner.cache_shards[p_shard_b].in_flight,
        key: "b.txt".to_owned(),
        notify: Arc::new(Notify::new()),
    };
    drop(poisoned_guard);
}

#[tokio::test]
async fn test_static_files_plugin_and_hook_lifecycle() {
    let dir_guard: TempDirGuard = make_temp_dir("hook");
    write(dir_guard.path.join("app.js"), b"console.log(1);").unwrap();
    assert!(StaticFilesPlugin::get().is_none());
    let (mut stream, client): (Stream, TcpStream) = make_loopback_stream().await;
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_method(Method::Get)
        .set_path("/assets/app.js".to_owned());
    assert_eq!(
        StaticFilesHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let hook_uninit: StaticFilesHook = StaticFilesHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        hook_uninit.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    drop(stream);
    drop(client);
    assert!(StaticFilesPlugin::init(StaticFilesConfig::new(dir_guard.path.join("bad"))).is_err());
    let cfg: StaticFilesConfig =
        StaticFilesConfig::new(&dir_guard.path).with_mount_prefix("/assets");
    let plugin: &'static StaticFilesPlugin = StaticFilesPlugin::init(cfg).unwrap();
    assert!(StaticFilesPlugin::get().is_some());
    assert_eq!(
        plugin.get_runtime().get_config().get_mount_prefix(),
        "/assets"
    );
    let (mut stream, mut client): (Stream, TcpStream) = make_loopback_stream().await;
    let mut post_ctx: Context = Context::default();
    post_ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/assets/app.js".to_owned());
    assert_eq!(
        StaticFilesHook::try_handle_sync(&mut stream, &mut post_ctx),
        Some(Status::Continue)
    );
    let mut get_ctx: Context = Context::default();
    get_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/assets/app.js".to_owned());
    get_ctx.get_mut_response().set_reason_phrase("");
    assert_eq!(
        StaticFilesHook::try_handle_sync(&mut stream, &mut get_ctx),
        None
    );
    let mut missing_ctx: Context = Context::default();
    missing_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/assets/missing.js".to_owned());
    let h_miss: StaticFilesHook = StaticFilesHook::new(&mut stream, &mut missing_ctx).await;
    assert_eq!(
        h_miss.handle(&mut stream, &mut missing_ctx).await,
        Status::Continue
    );
    let h_ok: StaticFilesHook = StaticFilesHook::new(&mut stream, &mut get_ctx).await;
    assert_eq!(h_ok.handle(&mut stream, &mut get_ctx).await, Status::Reject);
    let mut buf: [u8; 1024] = [0u8; 1024];
    let n: usize = client.read(&mut buf).await.unwrap();
    let wire_str: &str = from_utf8(&buf[..n]).unwrap();
    assert!(wire_str.starts_with("HTTP/1.1 200 OK\r\n"));
    let etag_line: &str = wire_str
        .lines()
        .find(|line: &&str| line.to_ascii_lowercase().starts_with("etag:"))
        .unwrap();
    let etag_val: String = etag_line.split_once(':').unwrap().1.trim().to_owned();
    let mut head_ctx: Context = Context::default();
    head_ctx
        .get_mut_request()
        .set_method(Method::Head)
        .set_path("/assets/app.js".to_owned());
    head_ctx.get_mut_response().set_reason_phrase(OK);
    let h_head: StaticFilesHook = StaticFilesHook::new(&mut stream, &mut head_ctx).await;
    assert_eq!(
        h_head.handle(&mut stream, &mut head_ctx).await,
        Status::Reject
    );
    let _: usize = client.read(&mut buf).await.unwrap();
    let mut splice_ok_ctx: Context = Context::default();
    splice_ok_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/assets/app.js".to_owned());
    splice_ok_ctx.get_mut_response().set_header("x-extra", "1");
    let h_sp_ok: StaticFilesHook = StaticFilesHook::new(&mut stream, &mut splice_ok_ctx).await;
    assert_eq!(
        h_sp_ok.handle(&mut stream, &mut splice_ok_ctx).await,
        Status::Reject
    );
    let _: usize = client.read(&mut buf).await.unwrap();
    let mut conflict_ok_ctx: Context = Context::default();
    conflict_ok_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/assets/app.js".to_owned());
    conflict_ok_ctx
        .get_mut_response()
        .set_header(CONTENT_TYPE, TEXT_PLAIN);
    let h_cf_ok: StaticFilesHook = StaticFilesHook::new(&mut stream, &mut conflict_ok_ctx).await;
    assert_eq!(
        h_cf_ok.handle(&mut stream, &mut conflict_ok_ctx).await,
        Status::Reject
    );
    let _: usize = client.read(&mut buf).await.unwrap();
    let mut inm_fast_ctx: Context = Context::default();
    inm_fast_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/assets/app.js".to_owned());
    inm_fast_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(IF_NONE_MATCH.to_owned(), VecDeque::from([etag_val.clone()]));
    let h_304: StaticFilesHook = StaticFilesHook::new(&mut stream, &mut inm_fast_ctx).await;
    assert_eq!(
        h_304.handle(&mut stream, &mut inm_fast_ctx).await,
        Status::Reject
    );
    let _: usize = client.read(&mut buf).await.unwrap();
    let mut inm_splice_ctx: Context = Context::default();
    inm_splice_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/assets/app.js".to_owned());
    inm_splice_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(IF_NONE_MATCH.to_owned(), VecDeque::from([etag_val.clone()]));
    inm_splice_ctx
        .get_mut_response()
        .set_header("x-extra", "304");
    let h_304_sp: StaticFilesHook = StaticFilesHook::new(&mut stream, &mut inm_splice_ctx).await;
    assert_eq!(
        h_304_sp.handle(&mut stream, &mut inm_splice_ctx).await,
        Status::Reject
    );
    let _: usize = client.read(&mut buf).await.unwrap();
    let mut inm_conflict_ctx: Context = Context::default();
    inm_conflict_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/assets/app.js".to_owned());
    inm_conflict_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(IF_NONE_MATCH.to_owned(), VecDeque::from([etag_val]));
    inm_conflict_ctx
        .get_mut_response()
        .set_header(ETAG, "\"override\"");
    let h_304_cf: StaticFilesHook = StaticFilesHook::new(&mut stream, &mut inm_conflict_ctx).await;
    assert_eq!(
        h_304_cf.handle(&mut stream, &mut inm_conflict_ctx).await,
        Status::Reject
    );
    let _: usize = client.read(&mut buf).await.unwrap();
    let mut range_ctx: Context = Context::default();
    range_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/assets/app.js".to_owned());
    range_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(RANGE.to_owned(), VecDeque::from(["bytes=0-3".to_owned()]));
    let h_rng: StaticFilesHook = StaticFilesHook::new(&mut stream, &mut range_ctx).await;
    assert_eq!(
        h_rng.handle(&mut stream, &mut range_ctx).await,
        Status::Reject
    );
    let _: usize = client.read(&mut buf).await.unwrap();
    let mut req10_ctx: Context = Context::default();
    req10_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http1_0)
        .set_method(Method::Get)
        .set_path("/assets/app.js".to_owned());
    let h_r10: StaticFilesHook = StaticFilesHook::new(&mut stream, &mut req10_ctx).await;
    assert_eq!(
        h_r10.handle(&mut stream, &mut req10_ctx).await,
        Status::Reject
    );
    let _: usize = client.read(&mut buf).await.unwrap();
    let mut resp10_ctx: Context = Context::default();
    resp10_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/assets/app.js".to_owned());
    resp10_ctx
        .get_mut_response()
        .set_version(HttpVersion::Http1_0);
    let h_p10: StaticFilesHook = StaticFilesHook::new(&mut stream, &mut resp10_ctx).await;
    assert_eq!(
        h_p10.handle(&mut stream, &mut resp10_ctx).await,
        Status::Reject
    );
    let _: usize = client.read(&mut buf).await.unwrap();
    let mut custom_reason_ctx: Context = Context::default();
    custom_reason_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/assets/app.js".to_owned());
    custom_reason_ctx
        .get_mut_response()
        .set_reason_phrase("Custom");
    let h_cr: StaticFilesHook = StaticFilesHook::new(&mut stream, &mut custom_reason_ctx).await;
    assert_eq!(
        h_cr.handle(&mut stream, &mut custom_reason_ctx).await,
        Status::Reject
    );
    let _: usize = client.read(&mut buf).await.unwrap();
    let mut bypass_hook_ctx: Context = Context::default();
    bypass_hook_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/assets/../etc/passwd".to_owned());
    let h_bp: StaticFilesHook = StaticFilesHook::new(&mut stream, &mut bypass_hook_ctx).await;
    assert_eq!(
        h_bp.handle(&mut stream, &mut bypass_hook_ctx).await,
        Status::Continue
    );
    assert!(
        !StaticFilesPlugin::get()
            .unwrap()
            .get_runtime()
            .serve_context(&mut bypass_hook_ctx)
            .await
    );
    bypass_hook_ctx
        .get_mut_request()
        .set_path("/not-mounted/foo".to_owned());
    assert!(
        !StaticFilesPlugin::get()
            .unwrap()
            .get_runtime()
            .serve_context(&mut bypass_hook_ctx)
            .await
    );
    drop(stream);
    drop(client);
    assert_eq!(
        accept_encoding_mask("gzip, deflate, br"),
        ENCODING_MASK_BR | ENCODING_MASK_GZIP
    );
    assert_eq!(
        accept_encoding_mask("gzip, deflate, br, zstd"),
        ENCODING_MASK_BR | ENCODING_MASK_GZIP
    );
    assert_eq!(
        accept_encoding_mask("gzip;q=, br;q=0x"),
        ENCODING_MASK_BR | ENCODING_MASK_GZIP
    );
    assert_eq!(accept_encoding_mask("gzip;q=0, br;q=0.0"), 0);
    assert!(StaticFilesPlugin::if_none_match_matches(
        "  \"1-2\"  ",
        "\"1-2\""
    ));
    assert!(!StaticFilesPlugin::if_none_match_matches("", "\"1-2\""));
    assert!(!StaticFilesPlugin::if_none_match_matches(
        "  ,  WX\"1-2\" , XX\"1-2\"  ",
        "\"1-2\""
    ));
    assert!(StaticFilesPlugin::if_none_match_matches(
        "  ,  W/\"1-2\"  ",
        "\"1-2\""
    ));
}

#[test]
fn static_files_simd_chunk_and_tail_branch_coverage() {
    assert!(StaticFilesPlugin::if_none_match_matches(
        "\"012345678901234\", \"t\"",
        "\"t\""
    ));
    assert!(StaticFilesPlugin::if_none_match_matches(
        "\"012345678901234567\", \"target-etag\"",
        "\"target-etag\""
    ));
    assert!(StaticFilesPlugin::if_none_match_matches(
        "\"a\", \"0123456789abcdef0123456789abcdef\", \"target-etag\"",
        "\"target-etag\""
    ));
    assert!(StaticFilesPlugin::if_none_match_matches(
        "\"0123456789abcdef0123456789abcdef\", \"target-etag\"",
        "\"target-etag\""
    ));
    assert!(!StaticFilesPlugin::if_none_match_matches(
        "\"0123456789abcdef0123456789abcdef0123456789\"",
        "\"target-etag\""
    ));
    assert_eq!(
        percent_decode_path("a%200123456789abcdef0123456789abcdef").as_deref(),
        Some("a 0123456789abcdef0123456789abcdef")
    );
    assert_eq!(
        percent_decode_path("0123456789abcdef0123456789abcdef%20tail").as_deref(),
        Some("0123456789abcdef0123456789abcdef tail")
    );
    assert_eq!(
        percent_decode_path("0123456789abcdef0123456789abcdef_clean").as_deref(),
        Some("0123456789abcdef0123456789abcdef_clean")
    );
    assert_eq!(
        find_path_special_simd(b"0123456789abcdef0123/tail"),
        Some(20)
    );
    assert_eq!(
        find_path_special_simd(b"0123456789abcdef0123456789clean"),
        None
    );
}

#[test]
fn static_files_wave14_swar_tail_and_large_headers_coverage() {
    assert_eq!(find_byte_simd(b"0123456789abX", b'X'), Some(12));
    assert_eq!(find_byte_simd(b"0123456789abc", b'X'), None);
    assert_eq!(find_path_special_simd(b"0123456789ab/c"), Some(12));
    assert_eq!(find_path_special_simd(b"0123456789abcd"), None);
    let mut req: Request = Request::default();
    for i in 0..24usize {
        let mut q: VecDeque<String> = VecDeque::new();
        q.push_back(format!("v{i}"));
        req.get_mut_headers().insert(format!("x-pad-{i}"), q);
    }
    let mut target: VecDeque<String> = VecDeque::new();
    target.push_back("first".to_owned());
    target.push_back("last".to_owned());
    req.get_mut_headers()
        .insert("if-none-match".to_owned(), target);
    let (ae_val, inm_val, rng_val): (Option<&str>, Option<&str>, Option<&str>) =
        scan_static_request_headers(&req, true);
    assert_eq!(ae_val, None);
    assert_eq!(inm_val, Some("last"));
    assert_eq!(rng_val, None);
    let mut ae_q: VecDeque<String> = VecDeque::new();
    ae_q.push_back("br".to_owned());
    req.get_mut_headers()
        .insert("accept-encoding".to_owned(), ae_q);
    let mut rng_q: VecDeque<String> = VecDeque::new();
    rng_q.push_back("bytes=0-3".to_owned());
    req.get_mut_headers().insert("range".to_owned(), rng_q);
    assert_eq!(
        scan_static_request_headers(&req, true),
        (Some("br"), Some("last"), Some("bytes=0-3"))
    );
    assert_eq!(
        scan_static_request_headers(&req, false),
        (None, Some("last"), Some("bytes=0-3"))
    );

    assert_eq!(
        find_path_special_simd(b"abcdef/ghijklmnopqrstuvwxyz"),
        Some(6)
    );
    assert!(validate_and_decode_relative_with_special("/aaaa\0bbbbccccddddeeee", false).is_none());
    assert!(validate_and_decode_relative_with_special("/aaaa\\bbbbccccddddeeee", false).is_none());
    assert!(validate_and_decode_relative_with_special("/aaaa%20bbbbccccddddeeee", false).is_some());
    assert!(validate_and_decode_relative_with_special("/aaaa%ZZbbbbccccddddeeee", false).is_none());
    assert!(
        validate_and_decode_relative_with_special("/aaaa/../bbbbccccddddeeee", false).is_none()
    );
    assert!(validate_and_decode_relative_with_special("/0123456789abcdef\0tail", false).is_none());
    assert!(validate_and_decode_relative_with_special("/0123456789abcdef\\tail", false).is_none());
    assert!(validate_and_decode_relative_with_special("/0123456789abcdef%20tail", false).is_some());
    assert!(validate_and_decode_relative_with_special("/0123456789abcdef%ZZtail", false).is_none());
    assert!(
        validate_and_decode_relative_with_special("/0123456789abcdef/../tail", false).is_none()
    );
    assert!(validate_and_decode_relative_with_special("/0123456789abcdef/sub/..", false).is_none());
    let mut long_resp: Response = Response::default();
    let _: &mut Response = long_resp.set_header("x-very-long-custom-response-header", "1");
    assert!(!has_conflicting_static_headers(long_resp.get_headers()));

    assert_eq!(
        accept_encoding_mask(AE_COMMON_GZIP_DEFLATE),
        ENCODING_MASK_GZIP
    );
    assert!(validate_and_decode_relative_with_special("/abcdefghijklmnopqrst", false).is_some());
    assert!(validate_and_decode_relative_with_special("/aaaa/bbbb/cccc/dddd", false).is_some());
    let mut same_len_req: Request = Request::default();
    let _: Option<VecDeque<String>> = same_len_req.get_mut_headers().insert(
        "x-len-15-header".to_owned(),
        VecDeque::from(["1".to_owned()]),
    );
    let _: Option<VecDeque<String>> = same_len_req
        .get_mut_headers()
        .insert("x-len-13-hdrs".to_owned(), VecDeque::from(["1".to_owned()]));
    let _: Option<VecDeque<String>> = same_len_req
        .get_mut_headers()
        .insert("x-len".to_owned(), VecDeque::from(["1".to_owned()]));
    let _: Option<VecDeque<String>> = same_len_req
        .get_mut_headers()
        .insert("host".to_owned(), VecDeque::from(["h".to_owned()]));
    assert_eq!(
        scan_static_request_headers(&same_len_req, true),
        (None, None, None)
    );
    let _: Option<VecDeque<String>> = same_len_req.get_mut_headers().insert(
        "accept-encoding".to_owned(),
        VecDeque::from(["gzip".to_owned()]),
    );
    let _: Option<VecDeque<String>> = same_len_req
        .get_mut_headers()
        .insert("range".to_owned(), VecDeque::from(["bytes=0-1".to_owned()]));
    assert_eq!(
        scan_static_request_headers(&same_len_req, true),
        (Some("gzip"), None, Some("bytes=0-1"))
    );
    assert_eq!(
        scan_static_request_headers(&same_len_req, false),
        (None, None, Some("bytes=0-1"))
    );
    let mut resp_hdrs: ResponseHeaders = ResponseHeaders::default();
    set_response_header_in_place(&mut resp_hdrs, "etag", "\"a\"");
    set_response_header_in_place(&mut resp_hdrs, "etag", "\"a\"");
    set_response_header_in_place(&mut resp_hdrs, "etag", "\"b\"");
    let _: Option<VecDeque<String>> = resp_hdrs.insert(
        "x-multi".to_owned(),
        VecDeque::from(["1".to_owned(), "2".to_owned()]),
    );
    set_response_header_in_place(&mut resp_hdrs, "x-multi", "3");
    assert_eq!(resp_hdrs.get("x-multi").unwrap().len(), 1);
    assert!(StaticFilesPlugin::if_none_match_matches(
        "W/\"1-2\"",
        "\"1-2\""
    ));
    assert!(!StaticFilesPlugin::if_none_match_matches(
        "X/\"1-2\"",
        "\"1-2\""
    ));
    assert!(!StaticFilesPlugin::if_none_match_matches(
        "W:\"1-2\"",
        "\"1-2\""
    ));
    assert!(!StaticFilesPlugin::if_none_match_matches(
        "W/\"9-9\"",
        "\"1-2\""
    ));
}
