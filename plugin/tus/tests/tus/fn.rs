use super::*;

struct TestObserver {
    events: Mutex<Vec<TusEvent>>,
    count: AtomicUsize,
}

impl TestObserver {
    fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
            count: AtomicUsize::new(0),
        }
    }

    fn snapshot(&self) -> Vec<TusEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl TusObserver for TestObserver {
    fn on_tus_event(&self, event: &TusEvent) {
        self.count.fetch_add(1, Ordering::Relaxed);
        self.events.lock().unwrap().push(event.clone());
    }
}

fn encode_base64_for_test(input: &[u8]) -> String {
    let mut out: String = String::new();
    let mut idx: usize = 0;
    while idx < input.len() {
        let b0: u8 = input[idx];
        let b1: u8 = if idx + 1 < input.len() {
            input[idx + 1]
        } else {
            0
        };
        let b2: u8 = if idx + 2 < input.len() {
            input[idx + 2]
        } else {
            0
        };
        out.push(BASE64_ENCODE_TABLE[(b0 >> 2) as usize] as char);
        out.push(BASE64_ENCODE_TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if idx + 1 < input.len() {
            out.push(BASE64_ENCODE_TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if idx + 2 < input.len() {
            out.push(BASE64_ENCODE_TABLE[(b2 & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        idx += 3;
    }
    out
}

fn make_ctx(method: Method, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    req.set_version(HttpVersion::Http1_1)
        .set_method(method)
        .set_path(path.to_owned())
        .set_body(body.to_vec());
    for &(name, value) in headers {
        req.get_mut_headers()
            .insert(name.to_owned(), VecDeque::from(vec![value.to_owned()]));
    }
    ctx
}

async fn tcp_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (
        Result<TcpStream, Error>,
        Result<(TcpStream, SocketAddr), Error>,
    ) = tokio::join!(TcpStream::connect(addr), listener.accept());
    let client: TcpStream = client_res.unwrap();
    let (server, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    (
        Stream::from_transport(server, RequestConfig::default(), false),
        client,
    )
}

async fn run_engine_wire(engine: &TusEngine, ctx: &mut Context) -> (Status, String) {
    let (mut stream, mut client_io): (Stream, TcpStream) = tcp_pair().await;
    let status: Status = engine.handle(&mut stream, ctx).await;
    drop(stream);
    let mut buf: Vec<u8> = Vec::new();
    let _: usize = client_io.read_to_end(&mut buf).await.unwrap();
    (status, String::from_utf8_lossy(&buf).into_owned())
}

#[test]
fn tus_config_validation_and_error_display() {
    let mut bad_prefix: TusConfig = TusConfig::default();
    bad_prefix.set_endpoint_prefix("files".to_owned());
    let err: TusError = TusEngine::compile(bad_prefix).err().unwrap();
    assert!(err.to_string().contains("files"));
    let mut slash_only: TusConfig = TusConfig::default();
    slash_only.set_endpoint_prefix("/".to_owned());
    assert!(matches!(
        TusEngine::compile(slash_only).err().unwrap(),
        TusError::InvalidPrefix(_)
    ));
    let mut multi_slash: TusConfig = TusConfig::default();
    multi_slash.set_endpoint_prefix("///".to_owned());
    assert!(matches!(
        TusEngine::compile(multi_slash).err().unwrap(),
        TusError::InvalidPrefix(_)
    ));
    let mut bad_ctl_prefix: TusConfig = TusConfig::default();
    bad_ctl_prefix.set_endpoint_prefix("/files?a=1".to_owned());
    assert!(matches!(
        TusEngine::compile(bad_ctl_prefix).err().unwrap(),
        TusError::InvalidPrefix(_)
    ));
    for bad in ["/files bad", "/files\x7f", "/files#frag"] {
        let mut cfg_bad: TusConfig = TusConfig::default();
        cfg_bad.set_endpoint_prefix(bad.to_owned());
        assert!(matches!(
            TusEngine::compile(cfg_bad).err().unwrap(),
            TusError::InvalidPrefix(_)
        ));
    }
    let mut bad_upload: TusConfig = TusConfig::default();
    bad_upload.set_max_upload_size(0);
    let err_upload: TusError = TusEngine::compile(bad_upload).err().unwrap();
    assert_eq!(err_upload, TusError::InvalidMaxUploadSize);
    assert!(!err_upload.to_string().is_empty());
    let mut bad_chunk: TusConfig = TusConfig::default();
    bad_chunk.set_max_chunk_size(0);
    let err_chunk: TusError = TusEngine::compile(bad_chunk).err().unwrap();
    assert_eq!(err_chunk, TusError::InvalidMaxChunkSize);
    assert!(!err_chunk.to_string().is_empty());
    let mut huge_chunk: TusConfig = TusConfig::default();
    huge_chunk.set_max_upload_size(100).set_max_chunk_size(200);
    assert_eq!(
        TusEngine::compile(huge_chunk).err().unwrap(),
        TusError::InvalidMaxChunkSize
    );
    let mut bad_active: TusConfig = TusConfig::default();
    bad_active.set_max_active_uploads(0);
    let err_active: TusError = TusEngine::compile(bad_active).err().unwrap();
    assert_eq!(err_active, TusError::InvalidMaxActiveUploads);
    assert!(!err_active.to_string().is_empty());
    let mut bad_ct: TusConfig = TusConfig::default();
    bad_ct.set_error_content_type("text/plain\r\nX-Inject: 1".to_owned());
    let err_ct: TusError = TusEngine::compile(bad_ct).err().unwrap();
    assert!(matches!(err_ct, TusError::InvalidHeaderValue(_)));
    assert!(!err_ct.to_string().is_empty());
    let mut empty_ct: TusConfig = TusConfig::default();
    empty_ct.set_error_content_type(String::new());
    assert!(matches!(
        TusEngine::compile(empty_ct).err().unwrap(),
        TusError::InvalidHeaderValue(_)
    ));
    assert!(!TusError::AlreadyInitialized.to_string().is_empty());
}

#[test]
fn tus_crypto_checksum_and_date_standard_vectors() {
    assert_eq!(compute_crc32(b"123456789"), 0xCBF4_3926);
    assert_eq!(compute_crc32(b""), 0x0000_0000);
    let sha_abc: Digest = digest(&SHA256, b"abc");
    let expected_abc: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
    assert!(constant_time_eq(sha_abc.as_ref(), &expected_abc));
    assert!(!constant_time_eq(sha_abc.as_ref(), &[0u8; 32]));
    assert!(!constant_time_eq(b"abc", b"abcd"));
    assert!(verify_chunk_checksum(
        TusChecksumAlgorithm::Sha256,
        &expected_abc,
        b"abc"
    ));
    assert!(verify_chunk_checksum(
        TusChecksumAlgorithm::Crc32,
        &0xCBF4_3926u32.to_be_bytes(),
        b"123456789"
    ));
    assert!(!verify_chunk_checksum(
        TusChecksumAlgorithm::Crc32,
        &0x1234_5678u32.to_be_bytes(),
        b"123456789"
    ));
    assert_eq!(format_imf_fixdate(0), "Thu, 01 Jan 1970 00:00:00 GMT");
    assert_eq!(
        format_imf_fixdate(784_111_777),
        "Sun, 06 Nov 1994 08:49:37 GMT"
    );
    assert_eq!(
        format_imf_fixdate(1_704_067_200),
        "Mon, 01 Jan 2024 00:00:00 GMT"
    );
    assert_eq!(
        format_imf_fixdate(1_709_164_800),
        "Thu, 29 Feb 2024 00:00:00 GMT"
    );
    assert_eq!(
        format_imf_fixdate(1_709_251_200),
        "Fri, 01 Mar 2024 00:00:00 GMT"
    );
}

#[test]
fn tus_helpers_base64_metadata_header_validation_and_routing() {
    assert!(is_valid_header_value(
        b"0123456789abcdef0123456789abcdef\tvalid-utf8-\xc3\xa9"
    ));
    assert!(!is_valid_header_value(b"0123456789abcdef\r\ninjected"));
    assert!(!is_valid_header_value(b"0123456789abcde\x7f"));
    assert!(!is_valid_header_value(b"short\x00bad"));
    assert!(!is_valid_header_value(b"short\x7f"));
    assert_eq!(match_tus_route("/files", "/files"), Some(None));
    assert_eq!(match_tus_route("/files/", "/files"), Some(None));
    assert_eq!(
        match_tus_route("/files/abc123", "/files"),
        Some(Some("abc123"))
    );
    assert_eq!(match_tus_route("/files/a/b", "/files"), None);
    assert_eq!(match_tus_route("/files2/abc", "/files"), None);
    assert_eq!(match_tus_route("/other", "/files"), None);
    assert_eq!(parse_ascii_usize("0"), Some(0));
    assert_eq!(parse_ascii_usize("12345"), Some(12345));
    assert_eq!(parse_ascii_usize(""), None);
    assert_eq!(parse_ascii_usize("-1"), None);
    assert_eq!(parse_ascii_usize("999999999999999999999999999999"), None);
    assert_eq!(decode_base64(""), Some(Vec::new()));
    assert_eq!(decode_base64("Zg=="), Some(b"f".to_vec()));
    assert_eq!(decode_base64("Zm8="), Some(b"fo".to_vec()));
    assert_eq!(decode_base64("Zm9v"), Some(b"foo".to_vec()));
    assert_eq!(decode_base64("abc"), None);
    assert_eq!(decode_base64("!!!!"), None);
    assert_eq!(decode_base64("A!!!"), None);
    assert_eq!(decode_base64("Zg=a"), None);
    assert_eq!(decode_base64("Zh=="), None);
    assert_eq!(decode_base64("Zm9="), None);
    assert_eq!(decode_base64("Zm!a"), None);
    assert_eq!(decode_base64("Zm=="), None);
    assert_eq!(decode_base64("Zm!=="), None);
    assert_eq!(decode_base64("Zm!="), None);
    assert_eq!(decode_base64("AAAAZg=="), Some(vec![0, 0, 0, b'f']));
    let meta_ok: MetadataPairs =
        parse_upload_metadata("filename dGVzdC50eHQ=,empty_flag", 1024).unwrap();
    assert_eq!(meta_ok.len(), 2);
    assert_eq!(meta_ok[0].0, "filename");
    assert_eq!(meta_ok[0].1, b"test.txt");
    assert_eq!(meta_ok[1].0, "empty_flag");
    assert!(meta_ok[1].1.is_empty());
    assert!(parse_upload_metadata("filename dGVzdC50eHQ=", 5).is_none());
    assert!(parse_upload_metadata("filename\r\nbad dGVzdA==", 1024).is_none());
    assert!(parse_upload_metadata("", 1024).is_none());
    assert!(parse_upload_metadata("bad key dGVzdA==", 1024).is_none());
    assert!(parse_upload_metadata("bad\tkey", 1024).is_none());
    assert!(parse_upload_metadata("bad\x7fkey", 1024).is_none());
    assert!(parse_upload_metadata("trailing_space ", 1024).is_none());
    assert!(parse_upload_metadata("key !!!", 1024).is_none());
    assert!(parse_upload_checksum("md5 AAAA").is_none());
    assert!(parse_upload_checksum("sha256").is_none());
    assert!(parse_upload_checksum("sha256 AAAA").is_none());
    assert!(parse_upload_checksum("crc32 AAAAAA==").is_some());
    assert!(is_tus_offset_content_type(
        "application/offset+octet-stream"
    ));
    assert!(is_tus_offset_content_type(
        "APPLICATION/OFFSET+OCTET-STREAM; charset=binary"
    ));
    assert!(!is_tus_offset_content_type("application/octet-stream"));
    let mut stack_buf: [u8; INT_STACK_BUF_LEN] = [0; INT_STACK_BUF_LEN];
    assert_eq!(format_usize_stack(0, &mut stack_buf), "0");
    assert_eq!(format_usize_stack(42, &mut stack_buf), "42");
    assert_eq!(
        build_extensions_header(false, false, false, false),
        "creation"
    );
    assert_eq!(
        build_extensions_header(true, true, true, true),
        "creation,creation-with-upload,termination,checksum,expiration"
    );
}

#[tokio::test]
async fn tus_full_upload_lifecycle_options_post_head_patch_delete() {
    let observer: Arc<TestObserver> = Arc::new(TestObserver::new());
    let mut config: TusConfig = TusConfig::default();
    config
        .set_endpoint_prefix("/files/".to_owned())
        .set_max_upload_size(1024)
        .set_max_chunk_size(512)
        .set_upload_ttl_secs(3600);
    let engine: TusEngine = TusEngine::compile_with_observer(
        config,
        Some(Arc::clone(&observer) as Arc<dyn TusObserver>),
    )
    .unwrap();
    assert!(engine.is_enabled());
    let mut bypass_ctx: Context = make_ctx(Method::Get, "/api/health", &[], &[]);
    let (bypass_status, bypass_wire): (Status, String) =
        run_engine_wire(&engine, &mut bypass_ctx).await;
    assert_eq!(bypass_status, Status::Continue);
    assert!(bypass_wire.is_empty());
    let mut opt_ctx: Context = make_ctx(Method::Options, "/files", &[], &[]);
    let (opt_status, opt_wire): (Status, String) = run_engine_wire(&engine, &mut opt_ctx).await;
    assert_eq!(opt_status, Status::Reject);
    assert!(opt_wire.starts_with("HTTP/1.1 204 No Content\r\n"));
    assert!(opt_wire.contains("tus-resumable: 1.0.0\r\n"));
    assert!(opt_wire.contains("tus-max-size: 1024\r\n"));
    assert!(opt_wire.contains("tus-checksum-algorithm: sha256,crc32\r\n"));
    let mut post_ctx: Context = make_ctx(
        Method::Post,
        "/files",
        &[
            ("Tus-Resumable", "1.0.0"),
            ("Upload-Length", "11"),
            ("Upload-Metadata", "filename aGVsbG8udHh0"),
        ],
        &[],
    );
    let (post_status, post_wire): (Status, String) = run_engine_wire(&engine, &mut post_ctx).await;
    assert_eq!(post_status, Status::Reject);
    assert!(post_wire.contains("201 Created"));
    let rec: TusDecisionRecord = post_ctx
        .try_get_attribute::<TusDecisionRecord, _>(ATTR_TUS_DECISION)
        .unwrap();
    assert_eq!(rec.get_decision(), TusDecision::Created);
    let upload_id: String = rec.get_upload_id().clone();
    assert_eq!(upload_id.len(), 24);
    assert_eq!(engine.active_upload_count(), 1);
    let item_path: String = format!("/files/{upload_id}");
    let mut head_ctx: Context =
        make_ctx(Method::Head, &item_path, &[("tus-resumable", "1.0.0")], &[]);
    let (head_status, head_wire): (Status, String) = run_engine_wire(&engine, &mut head_ctx).await;
    assert_eq!(head_status, Status::Reject);
    assert!(head_wire.contains("200 OK"));
    assert!(head_wire.contains("upload-offset:0"));
    assert!(head_wire.contains("upload-length:11"));
    assert!(head_wire.contains("cache-control:no-store"));
    assert!(head_wire.contains("upload-metadata:filename aGVsbG8udHh0"));
    let sha_chunk1: String = format!(
        "sha256 {}",
        encode_base64_for_test(digest(&SHA256, b"hello ").as_ref())
    );
    let mut patch1_ctx: Context = make_ctx(
        Method::Patch,
        &item_path,
        &[
            ("tus-resumable", "1.0.0"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
            ("upload-offset", "0"),
            ("upload-checksum", &sha_chunk1),
        ],
        b"hello ",
    );
    let (p1_status, p1_wire): (Status, String) = run_engine_wire(&engine, &mut patch1_ctx).await;
    assert_eq!(p1_status, Status::Reject);
    assert!(p1_wire.contains("204 No Content"));
    assert!(p1_wire.contains("upload-offset:6"));
    let crc_chunk2: String = format!(
        "crc32 {}",
        encode_base64_for_test(&compute_crc32(b"world").to_be_bytes())
    );
    let mut patch2_ctx: Context = make_ctx(
        Method::Patch,
        &item_path,
        &[
            ("tus-resumable", "1.0.0"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
            ("upload-offset", "6"),
            ("upload-checksum", &crc_chunk2),
        ],
        b"world",
    );
    let (p2_status, p2_wire): (Status, String) = run_engine_wire(&engine, &mut patch2_ctx).await;
    assert_eq!(p2_status, Status::Reject);
    assert!(p2_wire.contains("204 No Content"));
    assert!(p2_wire.contains("upload-offset:11"));
    let p2_rec: TusDecisionRecord = patch2_ctx
        .try_get_attribute::<TusDecisionRecord, _>(ATTR_TUS_DECISION)
        .unwrap();
    assert_eq!(p2_rec.get_decision(), TusDecision::Completed);
    let snap: TusUploadSnapshot = engine.get_upload(&upload_id).unwrap();
    assert_eq!(snap.get_offset(), 11);
    assert_eq!(snap.get_length(), Some(11));
    assert!(snap.get_completed());
    assert_eq!(snap.get_data().as_slice(), b"hello world");
    assert_eq!(snap.get_metadata_pairs().len(), 1);
    let mut item_opt_ctx: Context = make_ctx(Method::Options, &item_path, &[], &[]);
    let (item_opt_status, _): (Status, String) = run_engine_wire(&engine, &mut item_opt_ctx).await;
    assert_eq!(item_opt_status, Status::Reject);
    let mut del_ctx: Context = make_ctx(
        Method::Delete,
        &item_path,
        &[("tus-resumable", "1.0.0")],
        &[],
    );
    let (del_status, del_wire): (Status, String) = run_engine_wire(&engine, &mut del_ctx).await;
    assert_eq!(del_status, Status::Reject);
    assert!(del_wire.contains("204 No Content"));
    assert_eq!(engine.active_upload_count(), 0);
    assert!(engine.get_upload(&upload_id).is_none());
    let metrics: TusMetricsSnapshot = engine.metrics();
    assert_eq!(metrics.get_created(), 1);
    assert_eq!(metrics.get_chunks_received(), 2);
    assert_eq!(metrics.get_completed(), 1);
    assert_eq!(metrics.get_terminated(), 1);
    assert_eq!(metrics.get_bytes_received(), 11);
    assert_eq!(metrics.get_options_served(), 2);
    assert_eq!(metrics.get_head_served(), 1);
    assert_eq!(metrics.get_skipped(), 1);
    assert!(!observer.snapshot().is_empty());
}

#[tokio::test]
async fn tus_creation_with_upload_deferred_length_and_take_upload() {
    let mut config: TusConfig = TusConfig::default();
    config
        .set_upload_ttl_secs(0)
        .set_max_upload_size(1024)
        .set_max_chunk_size(512);
    let engine: TusEngine = TusEngine::compile(config).unwrap();
    let sha_inline: String = format!(
        "sha256 {}",
        encode_base64_for_test(digest(&SHA256, b"inline").as_ref())
    );
    let mut cwu_ctx: Context = make_ctx(
        Method::Post,
        "/files",
        &[
            ("tus-resumable", "1.0.0"),
            ("upload-length", "6"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
            ("upload-checksum", &sha_inline),
        ],
        b"inline",
    );
    let (cwu_status, cwu_wire): (Status, String) = run_engine_wire(&engine, &mut cwu_ctx).await;
    assert_eq!(cwu_status, Status::Reject);
    assert!(cwu_wire.contains("201 Created"));
    assert!(cwu_wire.contains("upload-offset:6"));
    let cwu_rec: TusDecisionRecord = cwu_ctx
        .try_get_attribute::<TusDecisionRecord, _>(ATTR_TUS_DECISION)
        .unwrap();
    assert_eq!(cwu_rec.get_decision(), TusDecision::Completed);
    let taken: TusUploadSnapshot = engine.take_upload(cwu_rec.get_upload_id()).unwrap();
    assert_eq!(taken.get_data().as_slice(), b"inline");
    assert!(taken.get_expires_at_secs().is_none());
    assert!(engine.take_upload(cwu_rec.get_upload_id()).is_none());
    let mut defer_ctx: Context = make_ctx(
        Method::Post,
        "/files",
        &[("tus-resumable", "1.0.0"), ("upload-defer-length", "1")],
        &[],
    );
    let (def_status, _): (Status, String) = run_engine_wire(&engine, &mut defer_ctx).await;
    assert_eq!(def_status, Status::Reject);
    let def_id: String = defer_ctx
        .try_get_attribute::<TusDecisionRecord, _>(ATTR_TUS_DECISION)
        .unwrap()
        .get_upload_id()
        .clone();
    let def_path: String = format!("/files/{def_id}");
    let mut head_def: Context =
        make_ctx(Method::Head, &def_path, &[("tus-resumable", "1.0.0")], &[]);
    let (_, head_wire): (Status, String) = run_engine_wire(&engine, &mut head_def).await;
    assert!(head_wire.contains("upload-defer-length:1"));
    let mut patch_def: Context = make_ctx(
        Method::Patch,
        &def_path,
        &[
            ("tus-resumable", "1.0.0"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
            ("upload-offset", "0"),
            ("upload-length", "4"),
        ],
        b"done",
    );
    let (_, patch_wire): (Status, String) = run_engine_wire(&engine, &mut patch_def).await;
    assert!(patch_wire.contains("204 No Content"));
    let snap: TusUploadSnapshot = engine.get_upload(&def_id).unwrap();
    assert!(snap.get_completed());
    assert_eq!(snap.get_data().as_slice(), b"done");
}

#[tokio::test]
async fn tus_rejections_conflicts_checksum_limits_capacity_and_expiration() {
    let mut config: TusConfig = TusConfig::default();
    config
        .set_max_upload_size(10)
        .set_max_chunk_size(6)
        .set_max_active_uploads(1)
        .set_upload_ttl_secs(60);
    let engine: TusEngine = TusEngine::compile(config).unwrap();
    let mut bad_ver: Context = make_ctx(Method::Post, "/files", &[("tus-resumable", "0.2.2")], &[]);
    let (_, w412): (Status, String) = run_engine_wire(&engine, &mut bad_ver).await;
    assert!(w412.contains("412 Precondition Failed"));
    let mut bad_meth: Context = make_ctx(Method::Get, "/files", &[], &[]);
    let (_, w405): (Status, String) = run_engine_wire(&engine, &mut bad_meth).await;
    assert!(w405.contains("405 Method Not Allowed"));
    let mut bad_item_meth: Context = make_ctx(Method::Get, "/files/abc", &[], &[]);
    let (_, w405_item): (Status, String) = run_engine_wire(&engine, &mut bad_item_meth).await;
    assert!(w405_item.contains("405 Method Not Allowed"));
    let mut bad_len: Context = make_ctx(
        Method::Post,
        "/files",
        &[("tus-resumable", "1.0.0"), ("upload-length", "abc")],
        &[],
    );
    let (_, w400_len): (Status, String) = run_engine_wire(&engine, &mut bad_len).await;
    assert!(w400_len.contains("400 Bad Request"));
    let mut too_big: Context = make_ctx(
        Method::Post,
        "/files",
        &[("tus-resumable", "1.0.0"), ("upload-length", "100")],
        &[],
    );
    let (_, w413_big): (Status, String) = run_engine_wire(&engine, &mut too_big).await;
    assert!(w413_big.contains("413 Payload Too Large"));
    let mut missing_len: Context =
        make_ctx(Method::Post, "/files", &[("tus-resumable", "1.0.0")], &[]);
    let (_, w400_miss): (Status, String) = run_engine_wire(&engine, &mut missing_len).await;
    assert!(w400_miss.contains("400 Bad Request"));
    let mut bad_meta: Context = make_ctx(
        Method::Post,
        "/files",
        &[
            ("tus-resumable", "1.0.0"),
            ("upload-length", "5"),
            ("upload-metadata", "badkey !!!"),
        ],
        &[],
    );
    let (_, w400_meta): (Status, String) = run_engine_wire(&engine, &mut bad_meta).await;
    assert!(w400_meta.contains("400 Bad Request"));
    let mut cwu_no_ct: Context = make_ctx(
        Method::Post,
        "/files",
        &[("tus-resumable", "1.0.0"), ("upload-length", "5")],
        b"hi",
    );
    let (_, w415_cwu): (Status, String) = run_engine_wire(&engine, &mut cwu_no_ct).await;
    assert!(w415_cwu.contains("415 Unsupported Media Type"));
    let mut cwu_bad_ct: Context = make_ctx(
        Method::Post,
        "/files",
        &[
            ("tus-resumable", "1.0.0"),
            ("upload-length", "5"),
            ("content-type", "text/plain"),
        ],
        b"hi",
    );
    let (_, w415_cwu2): (Status, String) = run_engine_wire(&engine, &mut cwu_bad_ct).await;
    assert!(w415_cwu2.contains("415 Unsupported Media Type"));
    let mut cwu_huge: Context = make_ctx(
        Method::Post,
        "/files",
        &[
            ("tus-resumable", "1.0.0"),
            ("upload-length", "10"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
        ],
        b"1234567",
    );
    let (_, w413_cwu): (Status, String) = run_engine_wire(&engine, &mut cwu_huge).await;
    assert!(w413_cwu.contains("413 Payload Too Large"));
    let mut cwu_over_total: Context = make_ctx(
        Method::Post,
        "/files",
        &[
            ("tus-resumable", "1.0.0"),
            ("upload-length", "2"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
        ],
        b"123",
    );
    let (_, w413_over): (Status, String) = run_engine_wire(&engine, &mut cwu_over_total).await;
    assert!(w413_over.contains("413 Payload Too Large"));
    let mut cwu_bad_cs_fmt: Context = make_ctx(
        Method::Post,
        "/files",
        &[
            ("tus-resumable", "1.0.0"),
            ("upload-length", "5"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
            ("upload-checksum", "md5 AAAA"),
        ],
        b"hi",
    );
    let (_, w400_cwu_cs): (Status, String) = run_engine_wire(&engine, &mut cwu_bad_cs_fmt).await;
    assert!(w400_cwu_cs.contains("400 Bad Request"));
    let mut cwu_bad_cs: Context = make_ctx(
        Method::Post,
        "/files",
        &[
            ("tus-resumable", "1.0.0"),
            ("upload-length", "5"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
            ("upload-checksum", "crc32 AAAAAA=="),
        ],
        b"hi",
    );
    let (_, w460_cwu): (Status, String) = run_engine_wire(&engine, &mut cwu_bad_cs).await;
    assert!(w460_cwu.contains("460 Checksum Mismatch"));
    let mut ok_post: Context = make_ctx(
        Method::Post,
        "/files",
        &[("tus-resumable", "1.0.0"), ("upload-length", "8")],
        &[],
    );
    let (_, _): (Status, String) = run_engine_wire(&engine, &mut ok_post).await;
    let id: String = ok_post
        .try_get_attribute::<TusDecisionRecord, _>(ATTR_TUS_DECISION)
        .unwrap()
        .get_upload_id()
        .clone();
    let item: String = format!("/files/{id}");
    let mut cap_post: Context = make_ctx(
        Method::Post,
        "/files",
        &[("tus-resumable", "1.0.0"), ("upload-length", "2")],
        &[],
    );
    let (_, w503): (Status, String) = run_engine_wire(&engine, &mut cap_post).await;
    assert!(w503.contains("503 Service Unavailable"));
    let mut head_ver: Context = make_ctx(Method::Head, &item, &[], &[]);
    let (_, w412_h): (Status, String) = run_engine_wire(&engine, &mut head_ver).await;
    assert!(w412_h.contains("412 Precondition Failed"));
    let mut head_404: Context = make_ctx(
        Method::Head,
        "/files/missing",
        &[("tus-resumable", "1.0.0")],
        &[],
    );
    let (_, w404_h): (Status, String) = run_engine_wire(&engine, &mut head_404).await;
    assert!(w404_h.contains("404 Not Found"));
    let mut p_ver: Context = make_ctx(Method::Patch, &item, &[], b"a");
    let (_, _): (Status, String) = run_engine_wire(&engine, &mut p_ver).await;
    let mut p_no_ct: Context = make_ctx(Method::Patch, &item, &[("tus-resumable", "1.0.0")], b"a");
    let (_, _): (Status, String) = run_engine_wire(&engine, &mut p_no_ct).await;
    let mut p_bad_ct: Context = make_ctx(
        Method::Patch,
        &item,
        &[("tus-resumable", "1.0.0"), ("content-type", "text/plain")],
        b"a",
    );
    let (_, _): (Status, String) = run_engine_wire(&engine, &mut p_bad_ct).await;
    let mut p_no_off: Context = make_ctx(
        Method::Patch,
        &item,
        &[
            ("tus-resumable", "1.0.0"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
        ],
        b"a",
    );
    let (_, _): (Status, String) = run_engine_wire(&engine, &mut p_no_off).await;
    let mut p_bad_off: Context = make_ctx(
        Method::Patch,
        &item,
        &[
            ("tus-resumable", "1.0.0"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
            ("upload-offset", "nan"),
        ],
        b"a",
    );
    let (_, _): (Status, String) = run_engine_wire(&engine, &mut p_bad_off).await;
    let mut p_big_chunk: Context = make_ctx(
        Method::Patch,
        &item,
        &[
            ("tus-resumable", "1.0.0"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
            ("upload-offset", "0"),
        ],
        b"1234567",
    );
    let (_, _): (Status, String) = run_engine_wire(&engine, &mut p_big_chunk).await;
    let mut p_bad_dlen: Context = make_ctx(
        Method::Patch,
        &item,
        &[
            ("tus-resumable", "1.0.0"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
            ("upload-offset", "0"),
            ("upload-length", "bad"),
        ],
        b"a",
    );
    let (_, _): (Status, String) = run_engine_wire(&engine, &mut p_bad_dlen).await;
    let mut p_huge_dlen: Context = make_ctx(
        Method::Patch,
        &item,
        &[
            ("tus-resumable", "1.0.0"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
            ("upload-offset", "0"),
            ("upload-length", "999"),
        ],
        b"a",
    );
    let (_, _): (Status, String) = run_engine_wire(&engine, &mut p_huge_dlen).await;
    let mut p_bad_cs_fmt: Context = make_ctx(
        Method::Patch,
        &item,
        &[
            ("tus-resumable", "1.0.0"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
            ("upload-offset", "0"),
            ("upload-checksum", "unknown AAAA"),
        ],
        b"a",
    );
    let (_, _): (Status, String) = run_engine_wire(&engine, &mut p_bad_cs_fmt).await;
    let mut p_bad_cs: Context = make_ctx(
        Method::Patch,
        &item,
        &[
            ("tus-resumable", "1.0.0"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
            ("upload-offset", "0"),
            ("upload-checksum", "crc32 AAAAAA=="),
        ],
        b"a",
    );
    let (_, w460_p): (Status, String) = run_engine_wire(&engine, &mut p_bad_cs).await;
    assert!(w460_p.contains("460 Checksum Mismatch"));
    let mut p_404: Context = make_ctx(
        Method::Patch,
        "/files/missing",
        &[
            ("tus-resumable", "1.0.0"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
            ("upload-offset", "0"),
        ],
        b"a",
    );
    let (_, w404_p): (Status, String) = run_engine_wire(&engine, &mut p_404).await;
    assert!(w404_p.contains("404 Not Found"));
    let mut p_409: Context = make_ctx(
        Method::Patch,
        &item,
        &[
            ("tus-resumable", "1.0.0"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
            ("upload-offset", "3"),
        ],
        b"a",
    );
    let (_, w409): (Status, String) = run_engine_wire(&engine, &mut p_409).await;
    assert!(w409.contains("409 Conflict"));
    assert!(w409.contains("upload-offset:0"));
    let mut p_dup_len: Context = make_ctx(
        Method::Patch,
        &item,
        &[
            ("tus-resumable", "1.0.0"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
            ("upload-offset", "0"),
            ("upload-length", "8"),
        ],
        b"a",
    );
    let (_, w400_dup): (Status, String) = run_engine_wire(&engine, &mut p_dup_len).await;
    assert!(w400_dup.contains("400 Bad Request"));
    let mut p_part1: Context = make_ctx(
        Method::Patch,
        &item,
        &[
            ("tus-resumable", "1.0.0"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
            ("upload-offset", "0"),
        ],
        b"12345",
    );
    let (_, _): (Status, String) = run_engine_wire(&engine, &mut p_part1).await;
    let mut p_overflow: Context = make_ctx(
        Method::Patch,
        &item,
        &[
            ("tus-resumable", "1.0.0"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
            ("upload-offset", "5"),
        ],
        b"6789",
    );
    let (_, w413_ov): (Status, String) = run_engine_wire(&engine, &mut p_overflow).await;
    assert!(w413_ov.contains("413 Payload Too Large"));
    let mut d_ver: Context = make_ctx(Method::Delete, &item, &[], &[]);
    let (_, w412_d): (Status, String) = run_engine_wire(&engine, &mut d_ver).await;
    assert!(w412_d.contains("412 Precondition Failed"));
    let mut d_404: Context = make_ctx(
        Method::Delete,
        "/files/missing",
        &[("tus-resumable", "1.0.0")],
        &[],
    );
    let (_, w404_d): (Status, String) = run_engine_wire(&engine, &mut d_404).await;
    assert!(w404_d.contains("404 Not Found"));
    let shard_idx: usize = upload_shard_index(&id);
    {
        let mut map: RwLockWriteGuard<'_, HashMapXxHash3_64<String, TusUploadSession>> =
            engine.inner.shards[shard_idx].sessions.write().unwrap();
        if let Some(session) = map.get_mut(&id) {
            session.expires_at_secs = Some(1);
        }
    }
    assert!(engine.get_upload(&id).is_none());
    let mut head_exp: Context = make_ctx(Method::Head, &item, &[("tus-resumable", "1.0.0")], &[]);
    let (_, w404_exp): (Status, String) = run_engine_wire(&engine, &mut head_exp).await;
    assert!(w404_exp.contains("404 Not Found"));
    assert_eq!(engine.active_upload_count(), 0);
    let mut post2: Context = make_ctx(
        Method::Post,
        "/files",
        &[("tus-resumable", "1.0.0"), ("upload-length", "4")],
        &[],
    );
    let (_, _): (Status, String) = run_engine_wire(&engine, &mut post2).await;
    let id2: String = post2
        .try_get_attribute::<TusDecisionRecord, _>(ATTR_TUS_DECISION)
        .unwrap()
        .get_upload_id()
        .clone();
    let item2: String = format!("/files/{id2}");
    let shard_idx2: usize = upload_shard_index(&id2);
    {
        let mut map: RwLockWriteGuard<'_, HashMapXxHash3_64<String, TusUploadSession>> =
            engine.inner.shards[shard_idx2].sessions.write().unwrap();
        if let Some(session) = map.get_mut(&id2) {
            session.expires_at_secs = Some(1);
        }
    }
    let mut patch_exp: Context = make_ctx(
        Method::Patch,
        &item2,
        &[
            ("tus-resumable", "1.0.0"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
            ("upload-offset", "0"),
        ],
        b"ab",
    );
    let (_, w404_pexp): (Status, String) = run_engine_wire(&engine, &mut patch_exp).await;
    assert!(w404_pexp.contains("404 Not Found"));
    let mut post3: Context = make_ctx(
        Method::Post,
        "/files",
        &[("tus-resumable", "1.0.0"), ("upload-length", "4")],
        &[],
    );
    let (_, _): (Status, String) = run_engine_wire(&engine, &mut post3).await;
    let id3: String = post3
        .try_get_attribute::<TusDecisionRecord, _>(ATTR_TUS_DECISION)
        .unwrap()
        .get_upload_id()
        .clone();
    let shard_idx3: usize = upload_shard_index(&id3);
    {
        let mut map: RwLockWriteGuard<'_, HashMapXxHash3_64<String, TusUploadSession>> =
            engine.inner.shards[shard_idx3].sessions.write().unwrap();
        if let Some(session) = map.get_mut(&id3) {
            session.expires_at_secs = Some(1);
        }
    }
    assert_eq!(engine.sweep_expired(), 1);
    assert_eq!(engine.sweep_expired(), 0);
    let mut def_post: Context = make_ctx(
        Method::Post,
        "/files",
        &[("tus-resumable", "1.0.0"), ("upload-defer-length", "1")],
        &[],
    );
    let (_, _): (Status, String) = run_engine_wire(&engine, &mut def_post).await;
    let def_id: String = def_post
        .try_get_attribute::<TusDecisionRecord, _>(ATTR_TUS_DECISION)
        .unwrap()
        .get_upload_id()
        .clone();
    let def_item: String = format!("/files/{def_id}");
    let mut def_c1: Context = make_ctx(
        Method::Patch,
        &def_item,
        &[
            ("tus-resumable", "1.0.0"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
            ("upload-offset", "0"),
        ],
        b"123456",
    );
    let (_, _): (Status, String) = run_engine_wire(&engine, &mut def_c1).await;
    let mut def_c2: Context = make_ctx(
        Method::Patch,
        &def_item,
        &[
            ("tus-resumable", "1.0.0"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
            ("upload-offset", "6"),
        ],
        b"12345",
    );
    let (_, w413_max): (Status, String) = run_engine_wire(&engine, &mut def_c2).await;
    assert!(w413_max.contains("413 Payload Too Large"));
    let mut bad_defer: Context = make_ctx(
        Method::Post,
        "/files",
        &[("tus-resumable", "1.0.0"), ("upload-defer-length", "2")],
        &[],
    );
    let (_, w400_def): (Status, String) = run_engine_wire(&engine, &mut bad_defer).await;
    assert!(w400_def.contains("400 Bad Request"));
    let mut cwu_no_cs_hdr: Context = make_ctx(
        Method::Post,
        "/files",
        &[
            ("tus-resumable", "1.0.0"),
            ("upload-length", "3"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
        ],
        b"xyz",
    );
    let engine_cs_on: TusEngine = TusEngine::compile(TusConfig::default()).unwrap();
    let (_, w201_nocs): (Status, String) = run_engine_wire(&engine_cs_on, &mut cwu_no_cs_hdr).await;
    assert!(w201_nocs.contains("201 Created"));
    let mut cwu_no_cs_cfg: TusConfig = TusConfig::default();
    cwu_no_cs_cfg
        .set_enable_checksum(false)
        .set_upload_ttl_secs(0);
    let engine_no_cs: TusEngine = TusEngine::compile(cwu_no_cs_cfg).unwrap();
    let mut cwu_plain: Context = make_ctx(
        Method::Post,
        "/files",
        &[
            ("tus-resumable", "1.0.0"),
            ("upload-defer-length", "1"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
        ],
        b"abc",
    );
    let (_, w201_cwu): (Status, String) = run_engine_wire(&engine_no_cs, &mut cwu_plain).await;
    assert!(w201_cwu.contains("201 Created"));
}

#[tokio::test]
async fn tus_disabled_extensions_monitor_kill_switch_http2_and_plugin_global() {
    let mut no_ext: TusConfig = TusConfig::default();
    no_ext
        .set_enable_creation_with_upload(false)
        .set_enable_termination(false)
        .set_enable_checksum(false)
        .set_upload_ttl_secs(0);
    let engine_no_ext: TusEngine = TusEngine::compile(no_ext).unwrap();
    let mut opt_h2: Context = make_ctx(Method::Options, "/files", &[], &[]);
    opt_h2.get_mut_request().set_version(HttpVersion::Http2);
    let (h2_status, h2_wire): (Status, String) = run_engine_wire(&engine_no_ext, &mut opt_h2).await;
    assert_eq!(h2_status, Status::Reject);
    assert!(h2_wire.contains("tus-extension:creation"));
    let mut cwu_off: Context = make_ctx(
        Method::Post,
        "/files",
        &[
            ("tus-resumable", "1.0.0"),
            ("upload-length", "4"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
        ],
        b"body",
    );
    let (_, w400): (Status, String) = run_engine_wire(&engine_no_ext, &mut cwu_off).await;
    assert!(w400.contains("400 Bad Request"));
    let mut del_off: Context = make_ctx(
        Method::Delete,
        "/files/any",
        &[("tus-resumable", "1.0.0")],
        &[],
    );
    let (_, w405): (Status, String) = run_engine_wire(&engine_no_ext, &mut del_off).await;
    assert!(w405.contains("405 Method Not Allowed"));
    let mut cs_h2: Context = make_ctx(
        Method::Patch,
        "/files/missing",
        &[
            ("tus-resumable", "1.0.0"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
            ("upload-offset", "0"),
        ],
        b"x",
    );
    cs_h2.get_mut_request().set_version(HttpVersion::Http2);
    let (_, w404_h2): (Status, String) = run_engine_wire(&engine_no_ext, &mut cs_h2).await;
    assert!(w404_h2.contains("404 Not Found"));
    let mut cs_460_h2: Context = make_ctx(
        Method::Post,
        "/files",
        &[
            ("tus-resumable", "1.0.0"),
            ("upload-length", "2"),
            ("content-type", TUS_OFFSET_CONTENT_TYPE),
            ("upload-checksum", "crc32 AAAAAA=="),
        ],
        b"hi",
    );
    cs_460_h2.get_mut_request().set_version(HttpVersion::Http2);
    let engine_cs: TusEngine = TusEngine::compile(TusConfig::default()).unwrap();
    let (_, w460_h2): (Status, String) = run_engine_wire(&engine_cs, &mut cs_460_h2).await;
    assert!(w460_h2.contains("460 Checksum Mismatch"));
    let mut mon_cfg: TusConfig = TusConfig::default();
    mon_cfg.set_mode(TusMode::Monitor);
    let mon_engine: TusEngine = TusEngine::compile(mon_cfg).unwrap();
    let mut mon_ctx: Context = make_ctx(Method::Post, "/files", &[], &[]);
    assert_eq!(
        mon_engine.evaluate_sync(&mut mon_ctx),
        Some(Status::Continue)
    );
    let mon_rec: TusDecisionRecord = mon_ctx
        .try_get_attribute::<TusDecisionRecord, _>(ATTR_TUS_DECISION)
        .unwrap();
    assert_eq!(mon_rec.get_decision(), TusDecision::Monitored);
    mon_engine.set_enabled(false);
    assert!(!mon_engine.is_enabled());
    let mut ks_ctx: Context = make_ctx(Method::Post, "/files", &[], &[]);
    assert_eq!(
        mon_engine.evaluate_sync(&mut ks_ctx),
        Some(Status::Continue)
    );
    let (mut empty_stream, _c_io): (Stream, TcpStream) = tcp_pair().await;
    let mut empty_ctx: Context = make_ctx(Method::Get, "/other", &[], &[]);
    assert_eq!(
        TusEngine::emit_pending_response(&mut empty_stream, &mut empty_ctx).await,
        Status::Continue
    );
    assert!(TusPlugin::engine().is_none());
    assert!(!TusPlugin::is_enabled());
    TusPlugin::set_enabled(false);
    assert!(TusPlugin::get_upload("none").is_none());
    assert!(TusPlugin::take_upload("none").is_none());
    assert_eq!(TusPlugin::sweep_expired(), 0);
    assert_eq!(TusPlugin::metrics().get_created(), 0);
    assert_eq!(
        TusRequestHook::try_handle_sync(&mut empty_stream, &mut empty_ctx),
        Some(Status::Continue)
    );
    TusPlugin::init(TusConfig::default()).unwrap();
    assert_eq!(
        TusPlugin::init(TusConfig::default()).err().unwrap(),
        TusError::AlreadyInitialized
    );
    assert!(TusPlugin::engine().is_some());
    assert!(TusPlugin::is_enabled());
    TusPlugin::set_enabled(false);
    assert!(!TusPlugin::is_enabled());
    TusPlugin::set_enabled(true);
    let (mut hook_stream, mut c2): (Stream, TcpStream) = tcp_pair().await;
    let mut hook_ctx: Context = make_ctx(Method::Options, "/files", &[], &[]);
    assert_eq!(
        TusRequestHook::try_handle_sync(&mut hook_stream, &mut hook_ctx),
        None
    );
    let hook: TusRequestHook = TusRequestHook::new(&mut hook_stream, &mut hook_ctx).await;
    assert_eq!(
        hook.handle(&mut hook_stream, &mut hook_ctx).await,
        Status::Reject
    );
    drop(hook_stream);
    let mut out_bytes: Vec<u8> = Vec::new();
    let _: usize = c2.read_to_end(&mut out_bytes).await.unwrap();
    assert!(String::from_utf8_lossy(&out_bytes).contains("tus-resumable: 1.0.0"));
    assert_eq!(TusPlugin::metrics().get_options_served(), 1);
    assert!(TusPlugin::get_upload("missing").is_none());
    assert!(TusPlugin::take_upload("missing").is_none());
    assert_eq!(TusPlugin::sweep_expired(), 0);
    let mut ka_ctx: Context = Context::default();
    assert!(take_tus_pending(&mut ka_ctx).is_none());
    let rec: TusDecisionRecord = TusDecisionRecord {
        decision: TusDecision::OptionsServed,
        upload_id: String::new(),
        offset: 0,
        total_length: None,
        chunk_bytes: 0,
    };
    store_tus_decision(&mut ka_ctx, rec.clone());
    store_tus_decision(&mut ka_ctx, rec.clone());
    let shared_rec: ArcAnySendSync = Arc::clone(
        ka_ctx
            .get_attributes()
            .get(ATTR_TUS_DECISION_MAP_KEY)
            .unwrap(),
    );
    store_tus_decision(&mut ka_ctx, rec.clone());
    drop(shared_rec);
    ka_ctx
        .get_mut_attributes()
        .insert(ATTR_TUS_DECISION_MAP_KEY.to_owned(), Arc::new(1u8));
    store_tus_decision(&mut ka_ctx, rec);
    let mut big_hdrs: [(&'static str, Cow<'static, str>); TUS_PENDING_MAX_HEADERS] =
        empty_pending_headers();
    big_hdrs[0] = (
        HEADER_UPLOAD_METADATA,
        Cow::Owned("a".repeat(TUS_WIRE_STACK_CAP + 32)),
    );
    let big_pend: TusPendingResponse = TusPendingResponse {
        status_code: HttpStatus::Ok.code(),
        reason_phrase: None,
        headers: big_hdrs,
        headers_len: 1,
        body: &[],
        frozen_wire: None,
    };
    let mut stack_buf: [MaybeUninit<u8>; TUS_WIRE_STACK_CAP] =
        [MaybeUninit::uninit(); TUS_WIRE_STACK_CAP];
    assert!(format_tus_h11_wire_stack(&big_pend, false, &mut stack_buf).is_none());
    store_tus_pending(&mut ka_ctx, big_pend.clone());
    store_tus_pending(&mut ka_ctx, big_pend.clone());
    let shared_p: ArcAnySendSync = Arc::clone(
        ka_ctx
            .get_attributes()
            .get(ATTR_TUS_PENDING_MAP_KEY)
            .unwrap(),
    );
    assert!(take_tus_pending(&mut ka_ctx).is_none());
    store_tus_pending(&mut ka_ctx, big_pend.clone());
    drop(shared_p);
    let (mut s_big, mut c_big): (Stream, TcpStream) = tcp_pair().await;
    ka_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_method(Method::Get);
    assert_eq!(
        TusEngine::emit_pending_response(&mut s_big, &mut ka_ctx).await,
        Status::Reject
    );
    drop(s_big);
    let mut big_out: Vec<u8> = Vec::new();
    let _: usize = c_big.read_to_end(&mut big_out).await.unwrap();
    assert!(big_out.len() > TUS_WIRE_STACK_CAP);
    ka_ctx
        .get_mut_attributes()
        .insert(ATTR_TUS_PENDING_MAP_KEY.to_owned(), Arc::new(1u8));
    assert!(take_tus_pending(&mut ka_ctx).is_none());
    store_tus_pending(&mut ka_ctx, big_pend.clone());
    assert!(take_tus_pending(&mut ka_ctx).is_some());
    store_tus_pending(&mut ka_ctx, big_pend);
    let (mut s_h2_head, _c_h2_head): (Stream, TcpStream) = tcp_pair().await;
    ka_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http2)
        .set_method(Method::Head);
    assert_eq!(
        TusEngine::emit_pending_response(&mut s_h2_head, &mut ka_ctx).await,
        Status::Reject
    );
}

#[tokio::test]
async fn tus_wave17_headers_base64_format_and_expiry_coverage() {
    let mut stack: [u8; INT_STACK_BUF_LEN] = [0u8; INT_STACK_BUF_LEN];
    assert_eq!(format_usize_stack(5_000_000_000, &mut stack), "5000000000");
    assert_eq!(decode_base64("!!=="), None);

    let empty_hdrs: RequestHeaders = RequestHeaders::default();
    let post_empty: TusPostHeaders<'_> = extract_post_headers(&empty_hdrs);
    assert!(post_empty.tus_resumable.is_none());
    let patch_empty: TusPatchHeaders<'_> = extract_patch_headers(&empty_hdrs);
    assert!(patch_empty.tus_resumable.is_none());

    let mut small_hdrs: RequestHeaders = RequestHeaders::default();
    small_hdrs.insert("x-empty-val".to_owned(), VecDeque::new());
    small_hdrs.insert("x-12-chars-a".to_owned(), VecDeque::from(["v".to_owned()]));
    small_hdrs.insert("x-13-chars-aa".to_owned(), VecDeque::from(["v".to_owned()]));
    small_hdrs.insert(
        "x-15-chars-aaaa".to_owned(),
        VecDeque::from(["v".to_owned()]),
    );
    small_hdrs.insert(
        "x-19-chars-aaaaaaaa".to_owned(),
        VecDeque::from(["v".to_owned()]),
    );
    assert_eq!(get_request_header(&small_hdrs, HEADER_TUS_RESUMABLE), None);
    let post_miss: TusPostHeaders<'_> = extract_post_headers(&small_hdrs);
    assert!(post_miss.content_type.is_none());
    let patch_miss: TusPatchHeaders<'_> = extract_patch_headers(&small_hdrs);
    assert!(patch_miss.content_type.is_none());

    let mut large_hdrs: RequestHeaders = RequestHeaders::default();
    for idx in 0..24usize {
        large_hdrs.insert(
            format!("x-extra-{idx}"),
            VecDeque::from([format!("v-{idx}")]),
        );
    }
    assert_eq!(get_request_header(&large_hdrs, HEADER_TUS_RESUMABLE), None);
    large_hdrs.insert(
        "Tus-Resumable".to_owned(),
        VecDeque::from(["1.0.0".to_owned()]),
    );
    large_hdrs.insert("x-13-chars-bb".to_owned(), VecDeque::from(["v".to_owned()]));
    assert_eq!(
        get_request_header(&large_hdrs, HEADER_TUS_RESUMABLE),
        Some("1.0.0")
    );
    large_hdrs.insert(
        HEADER_UPLOAD_LENGTH.to_owned(),
        VecDeque::from(["42".to_owned()]),
    );
    assert_eq!(
        get_request_header(&large_hdrs, HEADER_UPLOAD_LENGTH),
        Some("42")
    );
    assert_eq!(get_request_header(&large_hdrs, "x-nonmatch-13"), None);

    let mut ttl_cfg: TusConfig = TusConfig::default();
    ttl_cfg.set_upload_ttl_secs(3600);
    let engine: TusEngine = TusEngine::compile(ttl_cfg).unwrap();
    let shard: &TusSessionShard = &engine.inner.shards[0];
    let now: u64 = current_unix_secs();
    {
        let mut map: RwLockWriteGuard<'_, HashMapXxHash3_64<String, TusUploadSession>> =
            shard.sessions.write().unwrap();
        map.insert(
            "keep-none".to_owned(),
            TusUploadSession {
                length: Some(10),
                metadata: String::new(),
                metadata_pairs: Vec::new(),
                expires_at_secs: None,
                data: Vec::new(),
            },
        );
        map.insert(
            "keep-far".to_owned(),
            TusUploadSession {
                length: Some(10),
                metadata: String::new(),
                metadata_pairs: Vec::new(),
                expires_at_secs: Some(now + 5000),
                data: Vec::new(),
            },
        );
        map.insert(
            "keep-near".to_owned(),
            TusUploadSession {
                length: Some(10),
                metadata: String::new(),
                metadata_pairs: Vec::new(),
                expires_at_secs: Some(now + 1000),
                data: Vec::new(),
            },
        );
        map.insert(
            "keep-farther".to_owned(),
            TusUploadSession {
                length: Some(10),
                metadata: String::new(),
                metadata_pairs: Vec::new(),
                expires_at_secs: Some(now + 9000),
                data: Vec::new(),
            },
        );
    }
    assert_eq!(engine.sweep_expired(), 0);
    for s in engine.inner.shards.iter() {
        s.min_expiry_secs.store(0, Ordering::Relaxed);
    }
    let mut create_ctx: Context = make_ctx(
        Method::Post,
        "/files",
        &[("tus-resumable", "1.0.0"), ("upload-length", "4")],
        &[],
    );
    let (_, w201): (Status, String) = run_engine_wire(&engine, &mut create_ctx).await;
    assert!(w201.contains("201 Created"));
    let mut small_attrs: HashMap<String, ArcAnySendSync> = HashMap::new();
    let _: Option<ArcAnySendSync> = small_attrs.insert("unrelated".to_owned(), Arc::new(1u8));
    let _: Option<ArcAnySendSync> = small_attrs.insert("missinX".to_owned(), Arc::new(1u8));
    assert!(find_attr_mut(&mut small_attrs, "missing").is_none());
    let _: Option<ArcAnySendSync> = small_attrs.insert("target".to_owned(), Arc::new(2u8));
    assert!(find_attr_mut(&mut small_attrs, "target").is_some());
    let mut large_attrs: HashMap<String, ArcAnySendSync> = HashMap::with_capacity(32);
    let _: Option<ArcAnySendSync> = large_attrs.insert("target".to_owned(), Arc::new(3u8));
    assert!(find_attr_mut(&mut large_attrs, "target").is_some());
    assert!(find_attr_mut(&mut large_attrs, "absent").is_none());
    assert!(match_tus_route("/f", "/files").is_none());
    assert!(match_tus_route("/x", "/").is_none());
    assert_eq!(match_tus_route("/", "/"), Some(None));
}
