use super::*;

struct RecordingObserver {
    events: Mutex<Vec<DecompressionEvent>>,
}

impl RecordingObserver {
    fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
        }
    }

    fn snapshot(&self) -> Vec<DecompressionEvent> {
        let Self { events } = self;
        events.lock().unwrap().clone()
    }
}

impl DecompressionObserver for RecordingObserver {
    fn on_decompression_event(&self, event: &DecompressionEvent) {
        let Self { events } = self;
        events.lock().unwrap().push(event.clone());
    }
}

fn encode_gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder: GzEncoder<Vec<u8>> = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn encode_zlib_deflate(data: &[u8]) -> Vec<u8> {
    let mut encoder: ZlibEncoder<Vec<u8>> = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn encode_raw_deflate(data: &[u8]) -> Vec<u8> {
    let mut encoder: DeflateEncoder<Vec<u8>> = DeflateEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn encode_brotli(data: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    {
        let mut writer: CompressorWriter<&mut Vec<u8>> =
            CompressorWriter::new(&mut out, 4096, 4, 22);
        writer.write_all(data).unwrap();
        writer.flush().unwrap();
    }
    out
}

fn build_zstd_raw_frame(
    payload: &[u8],
    fcs_mode: u8,
    single_segment: bool,
    with_checksum: bool,
) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
    let mut fhd: u8 = (fcs_mode & 0x03) << 6;
    if single_segment {
        fhd |= 0x20;
    }
    if with_checksum {
        fhd |= 0x04;
    }
    out.push(fhd);
    if !single_segment {
        out.push(0x00);
    }
    match fcs_mode {
        0 => {
            if single_segment {
                out.push(payload.len() as u8);
            }
        }
        1 => {
            let val: u16 = (payload.len() - 256) as u16;
            out.extend_from_slice(&val.to_le_bytes());
        }
        2 => {
            let val: u32 = payload.len() as u32;
            out.extend_from_slice(&val.to_le_bytes());
        }
        _ => {
            let val: u64 = payload.len() as u64;
            out.extend_from_slice(&val.to_le_bytes());
        }
    }
    let block_hdr: u32 = 1u32 | ((payload.len() as u32) << 3);
    out.push((block_hdr & 0xFF) as u8);
    out.push(((block_hdr >> 8) & 0xFF) as u8);
    out.push(((block_hdr >> 16) & 0xFF) as u8);
    out.extend_from_slice(payload);
    if with_checksum {
        let checksum: u32 = (XxHash64::oneshot(0, payload) & 0xFFFF_FFFF) as u32;
        out.extend_from_slice(&checksum.to_le_bytes());
    }
    out
}

fn build_zstd_rle_frame(fill: u8, repeat_len: usize, declared_fcs: Option<u32>) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
    if let Some(fcs) = declared_fcs {
        out.push(0x80 | 0x20);
        out.extend_from_slice(&fcs.to_le_bytes());
    } else {
        out.push(0x00);
        out.push(0x00);
    }
    let block_hdr: u32 = 1u32 | (1u32 << 1) | ((repeat_len as u32) << 3);
    out.push((block_hdr & 0xFF) as u8);
    out.push(((block_hdr >> 8) & 0xFF) as u8);
    out.push(((block_hdr >> 16) & 0xFF) as u8);
    out.push(fill);
    out
}

fn make_ctx(
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
    version: HttpVersion,
) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    req.set_method(method)
        .set_path(path.to_owned())
        .set_version(version)
        .set_body(body);
    for (name, value) in headers {
        let entry: &mut VecDeque<String> =
            req.get_mut_headers().entry((*name).to_owned()).or_default();
        entry.push_back((*value).to_owned());
    }
    ctx
}

async fn make_connected_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        hyperlane::tokio::join!(TcpStream::connect(addr), listener.accept());
    let client: TcpStream = client_res.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    let stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    (stream, client)
}

#[test]
fn decompression_helpers_simd_paths_and_formatting() {
    assert!(!is_valid_header_name_simd(""));
    assert!(is_valid_header_name_simd("x-decomp"));
    assert!(is_valid_header_name_simd(
        "X-Decompression-Long-Header-Name-0123456789_OK"
    ));
    assert!(is_valid_header_name_simd("x-special-tchar!#$%&'*+.^`|~"));
    assert!(!is_valid_header_name_simd("bad header"));
    assert!(!is_valid_header_name_simd(
        "X-Long-Bad-Header-Name\r\nInject"
    ));
    assert!(!is_valid_header_name_simd(
        "X-Long-Header-Name-0123456789:bad"
    ));
    assert!(is_valid_header_value_swar(b"short"));
    assert!(is_valid_header_value_swar(b"exact8ch"));
    assert!(is_valid_header_value_swar(b"good\tvalue12345678"));
    assert!(!is_valid_header_value_swar(b"bad\rvalue"));
    assert!(!is_valid_header_value_swar(b"1234567\x7f"));
    assert!(!is_valid_header_value_swar(b"12345678\x00tail"));
    assert!(!is_valid_header_value_swar(b"1234567890\x01"));
    assert!(is_valid_header_value_simd(""));
    assert!(is_valid_header_value_simd("short-val"));
    assert!(is_valid_header_value_simd(
        "long-printable-header-value-0123456789\twith-tab"
    ));
    assert!(!is_valid_header_value_simd(
        "long-bad-header-value-with-newline\n0123456789"
    ));
    assert!(!is_valid_header_value_simd(
        "bad\n0123456789abcdef0123456789ab"
    ));
    assert!(!is_valid_header_value_simd("bad\x7fvalue"));
    assert!(is_valid_path("/"));
    assert!(is_valid_path("/api/v1/upload"));
    assert!(!is_valid_path("no-slash"));
    assert!(!is_valid_path("/bad path"));
    assert!(!is_valid_path("/bad\x7fpath"));
    assert_eq!(normalize_prefix("/"), "/");
    assert_eq!(normalize_prefix("///"), "/");
    assert_eq!(normalize_prefix("/api/v1/"), "/api/v1");
    assert!(path_matches_prefix("/anything", "/"));
    assert!(path_matches_prefix("/api", "/api"));
    assert!(path_matches_prefix("/api/upload", "/api"));
    assert!(!path_matches_prefix("/ap", "/api"));
    assert!(!path_matches_prefix("/apiv2", "/api"));
    assert!(!path_matches_prefix("/other", "/api"));
    assert_eq!(method_to_bit(&Method::Get), METHOD_BIT_GET);
    assert_eq!(method_to_bit(&Method::Head), METHOD_BIT_HEAD);
    assert_eq!(method_to_bit(&Method::Post), METHOD_BIT_POST);
    assert_eq!(method_to_bit(&Method::Put), METHOD_BIT_PUT);
    assert_eq!(method_to_bit(&Method::Delete), METHOD_BIT_DELETE);
    assert_eq!(method_to_bit(&Method::Patch), METHOD_BIT_PATCH);
    assert_eq!(method_to_bit(&Method::Options), METHOD_BIT_OPTIONS);
    assert_eq!(method_to_bit(&Method::Connect), METHOD_BIT_CONNECT);
    assert_eq!(method_to_bit(&Method::Trace), METHOD_BIT_TRACE);
    assert_eq!(
        method_to_bit(&Method::Unknown("CUSTOM".to_owned())),
        METHOD_BIT_OTHER
    );
    let mut stack_buf: [u8; USIZE_STACK_BUF_LEN] = [0u8; USIZE_STACK_BUF_LEN];
    assert_eq!(format_usize_stack(0, &mut stack_buf), "0");
    assert_eq!(format_usize_stack(123456, &mut stack_buf), "123456");
    assert_eq!(compute_effective_limit(10, 1024, 0, 100), 1024);
    assert_eq!(compute_effective_limit(10, 1024, 5, 100), 100);
    assert_eq!(compute_effective_limit(50, 1024, 5, 100), 250);
    assert_eq!(compute_effective_limit(500, 1024, 10, 100), 1024);
    assert_eq!(
        reject_http_status(DecompressionRejectReason::ZipBomb),
        HttpStatus::PayloadTooLarge
    );
    assert_eq!(
        reject_http_status(DecompressionRejectReason::UnsupportedEncoding),
        HttpStatus::UnsupportedMediaType
    );
    assert_eq!(
        reject_http_status(DecompressionRejectReason::CorruptPayload),
        HttpStatus::BadRequest
    );
    assert_eq!(
        reject_status_line(DecompressionRejectReason::ZipBomb),
        WIRE_STATUS_413
    );
    assert_eq!(
        reject_status_line(DecompressionRejectReason::UnsupportedEncoding),
        WIRE_STATUS_415
    );
    assert_eq!(
        reject_status_line(DecompressionRejectReason::CorruptPayload),
        WIRE_STATUS_400
    );
    assert_eq!(
        reject_label(DecompressionRejectReason::ZipBomb),
        REJECT_LABEL_ZIP_BOMB
    );
    assert_eq!(
        reject_label(DecompressionRejectReason::UnsupportedEncoding),
        REJECT_LABEL_UNSUPPORTED
    );
    assert_eq!(
        reject_label(DecompressionRejectReason::CorruptPayload),
        REJECT_LABEL_CORRUPT
    );
    let wire_plain: Box<[u8]> = build_frozen_reject_wire(
        DecompressionRejectReason::ZipBomb,
        DEFAULT_ERROR_CONTENT_TYPE,
        b"too big",
        "",
        false,
    );
    let wire_diag_head: Box<[u8]> = build_frozen_reject_wire(
        DecompressionRejectReason::CorruptPayload,
        DEFAULT_ERROR_CONTENT_TYPE,
        b"bad",
        "x-decomp-err",
        true,
    );
    let plain_text: &str = from_utf8(&wire_plain).unwrap();
    let diag_text: &str = from_utf8(&wire_diag_head).unwrap();
    assert!(plain_text.starts_with(WIRE_STATUS_413));
    assert!(plain_text.ends_with("too big"));
    assert!(diag_text.contains("x-decomp-err: corrupt\r\n"));
    assert!(diag_text.ends_with("\r\n\r\n"));
}

#[test]
fn decompression_config_validation_and_error_display() {
    assert!(
        DecompressionError::InvalidPath("bad".to_owned())
            .to_string()
            .contains("bad")
    );
    assert!(
        DecompressionError::InvalidHeaderName("bad name".to_owned())
            .to_string()
            .contains("bad name")
    );
    assert!(
        DecompressionError::InvalidHeaderValue("bad\r\n".to_owned())
            .to_string()
            .contains("bad")
    );
    assert!(
        DecompressionError::InvalidMaxBytes
            .to_string()
            .contains("max_decompressed_bytes")
    );
    assert!(
        DecompressionError::InvalidChainDepth
            .to_string()
            .contains("max_chain_depth")
    );
    assert!(
        DecompressionError::AlreadyInitialized
            .to_string()
            .contains("already initialized")
    );
    let bad_max: DecompressionConfig =
        DecompressionConfig::default().with_max_decompressed_bytes(0);
    assert_eq!(
        DecompressionEngine::compile(bad_max).err(),
        Some(DecompressionError::InvalidMaxBytes)
    );
    let bad_depth_zero: DecompressionConfig =
        DecompressionConfig::default().with_max_chain_depth(0);
    assert_eq!(
        DecompressionEngine::compile(bad_depth_zero).err(),
        Some(DecompressionError::InvalidChainDepth)
    );
    let bad_depth_high: DecompressionConfig =
        DecompressionConfig::default().with_max_chain_depth(MAX_ALLOWED_CHAIN_DEPTH + 1);
    assert_eq!(
        DecompressionEngine::compile(bad_depth_high).err(),
        Some(DecompressionError::InvalidChainDepth)
    );
    let mut bad_inc: DecompressionConfig = DecompressionConfig::default();
    bad_inc.set_include_prefixes(vec!["relative".to_owned()]);
    assert_eq!(
        DecompressionEngine::compile(bad_inc).err(),
        Some(DecompressionError::InvalidPath("relative".to_owned()))
    );
    let mut bad_exc_path: DecompressionConfig = DecompressionConfig::default();
    bad_exc_path.set_exclude_paths(vec!["no-slash".to_owned()]);
    assert_eq!(
        DecompressionEngine::compile(bad_exc_path).err(),
        Some(DecompressionError::InvalidPath("no-slash".to_owned()))
    );
    let mut bad_exc_pref: DecompressionConfig = DecompressionConfig::default();
    bad_exc_pref.set_exclude_prefixes(vec!["/bad prefix".to_owned()]);
    assert_eq!(
        DecompressionEngine::compile(bad_exc_pref).err(),
        Some(DecompressionError::InvalidPath("/bad prefix".to_owned()))
    );
    let mut bad_ct_empty: DecompressionConfig = DecompressionConfig::default();
    bad_ct_empty.set_error_content_type(String::new());
    assert_eq!(
        DecompressionEngine::compile(bad_ct_empty).err(),
        Some(DecompressionError::InvalidHeaderValue(String::new()))
    );
    let mut bad_ct_ctrl: DecompressionConfig = DecompressionConfig::default();
    bad_ct_ctrl.set_error_content_type("text/plain\r\nX-Evil: 1".to_owned());
    assert!(matches!(
        DecompressionEngine::compile(bad_ct_ctrl),
        Err(DecompressionError::InvalidHeaderValue(_))
    ));
    let bad_diag: DecompressionConfig =
        DecompressionConfig::default().with_diagnostic_header("bad header");
    assert_eq!(
        DecompressionEngine::compile(bad_diag).err(),
        Some(DecompressionError::InvalidHeaderName(
            "bad header".to_owned()
        ))
    );
    let mut large_exclude: DecompressionConfig = DecompressionConfig::default();
    let paths: Vec<String> = (0..12).map(|i: usize| format!("/excluded/{i}")).collect();
    large_exclude.set_exclude_paths(paths);
    let engine: DecompressionEngine = DecompressionEngine::compile(large_exclude).unwrap();
    let mut ctx_excluded: Context = make_ctx(
        Method::Post,
        "/excluded/5",
        &[("content-encoding", "gzip")],
        encode_gzip(b"hello"),
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_excluded),
        DecompressionDecision::Skipped
    );
    let mut ctx_allowed: Context = make_ctx(
        Method::Post,
        "/included/5",
        &[("content-encoding", "gzip")],
        encode_gzip(b"hello"),
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_allowed),
        DecompressionDecision::Decompressed
    );
}

#[test]
fn decompression_codecs_chains_and_zip_bomb_defense() {
    let payload: Vec<u8> = b"{\"hello\":\"hyperlane-decompression-engine\"}".to_vec();
    let engine: DecompressionEngine = DecompressionEngine::compile(
        DecompressionConfig::default()
            .with_max_decompressed_bytes(4096)
            .with_max_expansion_ratio(20)
            .with_ratio_exempt_bytes(512)
            .with_max_chain_depth(3),
    )
    .unwrap();
    let mut ctx_gz: Context = make_ctx(
        Method::Post,
        "/upload",
        &[("Content-Encoding", "x-gzip"), ("content-length", "999")],
        encode_gzip(&payload),
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_gz),
        DecompressionDecision::Decompressed
    );
    assert_eq!(ctx_gz.get_request().get_body(), &payload);
    assert!(
        !ctx_gz
            .get_request()
            .get_headers()
            .contains_key("Content-Encoding")
    );
    assert_eq!(
        ctx_gz
            .get_request()
            .get_headers()
            .get(CONTENT_LENGTH)
            .and_then(|v: &VecDeque<String>| v.front())
            .map(String::as_str),
        Some("42")
    );
    let mut ctx_zlib: Context = make_ctx(
        Method::Post,
        "/upload",
        &[("content-encoding", "deflate")],
        encode_zlib_deflate(&payload),
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_zlib),
        DecompressionDecision::Decompressed
    );
    assert_eq!(ctx_zlib.get_request().get_body(), &payload);
    let mut ctx_raw_def: Context = make_ctx(
        Method::Post,
        "/upload",
        &[("content-encoding", "deflate")],
        encode_raw_deflate(&payload),
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_raw_def),
        DecompressionDecision::Decompressed
    );
    assert_eq!(ctx_raw_def.get_request().get_body(), &payload);
    let mut ctx_br: Context = make_ctx(
        Method::Post,
        "/upload",
        &[("content-encoding", "br")],
        encode_brotli(&payload),
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_br),
        DecompressionDecision::Decompressed
    );
    assert_eq!(ctx_br.get_request().get_body(), &payload);
    let zstd_raw_single: Vec<u8> = build_zstd_raw_frame(&payload, 0, true, true);
    let mut ctx_zstd: Context = make_ctx(
        Method::Post,
        "/upload",
        &[("content-encoding", "zstd")],
        zstd_raw_single,
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_zstd),
        DecompressionDecision::Decompressed
    );
    assert_eq!(ctx_zstd.get_request().get_body(), &payload);
    let chained_inner: Vec<u8> = encode_zlib_deflate(&payload);
    let chained_outer: Vec<u8> = encode_gzip(&chained_inner);
    let mut ctx_chain: Context = make_ctx(
        Method::Post,
        "/upload",
        &[("content-encoding", "identity, , deflate, gzip")],
        chained_outer,
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_chain),
        DecompressionDecision::Decompressed
    );
    assert_eq!(ctx_chain.get_request().get_body(), &payload);
    let rec: DecompressionDecisionRecord = DecompressionPlugin::decision(&ctx_chain).unwrap();
    assert_eq!(rec.get_decision(), DecompressionDecision::Decompressed);
    assert_eq!(rec.get_bytes_out(), payload.len());
    assert_eq!(rec.get_layers(), 2);
    assert!(rec.get_bytes_in() > 0);
    let bomb_zeros: Vec<u8> = vec![0u8; 64 * 1024];
    let gzip_bomb: Vec<u8> = encode_gzip(&bomb_zeros);
    let mut ctx_gz_bomb: Context = make_ctx(
        Method::Post,
        "/upload",
        &[("content-encoding", "gzip")],
        gzip_bomb,
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_gz_bomb),
        DecompressionDecision::Rejected(DecompressionRejectReason::ZipBomb)
    );
    let zlib_bomb: Vec<u8> = encode_zlib_deflate(&bomb_zeros);
    let mut ctx_zlib_bomb: Context = make_ctx(
        Method::Post,
        "/upload",
        &[("content-encoding", "deflate")],
        zlib_bomb,
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_zlib_bomb),
        DecompressionDecision::Rejected(DecompressionRejectReason::ZipBomb)
    );
    let ratio_engine: DecompressionEngine = DecompressionEngine::compile(
        DecompressionConfig::default()
            .with_max_decompressed_bytes(1024 * 1024)
            .with_max_expansion_ratio(5)
            .with_ratio_exempt_bytes(64),
    )
    .unwrap();
    let ratio_payload: Vec<u8> = vec![b'A'; 4096];
    let ratio_br: Vec<u8> = encode_brotli(&ratio_payload);
    let mut ctx_ratio_bomb: Context = make_ctx(
        Method::Post,
        "/upload",
        &[("content-encoding", "br")],
        ratio_br,
        HttpVersion::Http1_1,
    );
    assert_eq!(
        ratio_engine.evaluate_request(&mut ctx_ratio_bomb),
        DecompressionDecision::Rejected(DecompressionRejectReason::ZipBomb)
    );
    let mut ctx_deep_chain: Context = make_ctx(
        Method::Post,
        "/upload",
        &[("content-encoding", "gzip, deflate, br, zstd")],
        b"dummy".to_vec(),
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_deep_chain),
        DecompressionDecision::Rejected(DecompressionRejectReason::ZipBomb)
    );
    let mut ctx_corrupt_hdr: Context = make_ctx(
        Method::Post,
        "/upload",
        &[("content-encoding", "gzip\r\n")],
        b"dummy".to_vec(),
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_corrupt_hdr),
        DecompressionDecision::Rejected(DecompressionRejectReason::CorruptPayload)
    );
    let mut ctx_corrupt_body: Context = make_ctx(
        Method::Post,
        "/upload",
        &[("content-encoding", "gzip")],
        b"not-a-valid-gzip-payload".to_vec(),
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_corrupt_body),
        DecompressionDecision::Rejected(DecompressionRejectReason::CorruptPayload)
    );
    let mut ctx_corrupt_def: Context = make_ctx(
        Method::Post,
        "/upload",
        &[("content-encoding", "deflate")],
        b"\xff\xff\xff\xff".to_vec(),
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_corrupt_def),
        DecompressionDecision::Rejected(DecompressionRejectReason::CorruptPayload)
    );
    let mut ctx_unknown: Context = make_ctx(
        Method::Post,
        "/upload",
        &[("content-encoding", "lz4")],
        b"dummy".to_vec(),
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_unknown),
        DecompressionDecision::Rejected(DecompressionRejectReason::UnsupportedEncoding)
    );
    let disabled_codecs: DecompressionEngine = DecompressionEngine::compile(
        DecompressionConfig::default().with_codecs(false, false, false, false),
    )
    .unwrap();
    for enc in ["gzip", "deflate", "br", "zstd"] {
        let mut ctx_dis: Context = make_ctx(
            Method::Post,
            "/upload",
            &[("content-encoding", enc)],
            b"payload".to_vec(),
            HttpVersion::Http1_1,
        );
        assert_eq!(
            disabled_codecs.evaluate_request(&mut ctx_dis),
            DecompressionDecision::Rejected(DecompressionRejectReason::UnsupportedEncoding)
        );
    }
    let snap: DecompressionMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_decompressed(), 6);
    assert_eq!(snap.get_rejected_zip_bomb(), 3);
    assert_eq!(snap.get_rejected_unsupported(), 1);
    assert_eq!(snap.get_rejected_corrupt(), 3);
    assert!(snap.get_bytes_in() > 0);
    assert!(snap.get_bytes_out() > 0);
    engine.reset_metrics();
    assert_eq!(engine.metrics(), DecompressionMetricsSnapshot::default());
}

#[test]
fn decompression_zstd_all_frame_and_error_branches() {
    assert_eq!(
        decompress_zstd(&[], 1024),
        Err(DecompressionRejectReason::CorruptPayload)
    );
    assert_eq!(
        decompress_zstd(&[0x01, 0x02], 1024),
        Err(DecompressionRejectReason::CorruptPayload)
    );
    assert_eq!(
        decompress_zstd(&[0x01, 0x02, 0x03, 0x04], 1024),
        Err(DecompressionRejectReason::CorruptPayload)
    );
    let mut skip_and_rle: Vec<u8> = Vec::new();
    skip_and_rle.extend_from_slice(&ZSTD_SKIPPABLE_MAGIC_MIN.to_le_bytes());
    skip_and_rle.extend_from_slice(&3u32.to_le_bytes());
    skip_and_rle.extend_from_slice(b"abc");
    skip_and_rle.extend_from_slice(&build_zstd_rle_frame(b'Z', 16, None));
    assert_eq!(decompress_zstd(&skip_and_rle, 1024), Ok(vec![b'Z'; 16]));
    let mut trunc_skip: Vec<u8> = Vec::new();
    trunc_skip.extend_from_slice(&ZSTD_SKIPPABLE_MAGIC_MAX.to_le_bytes());
    trunc_skip.extend_from_slice(&100u32.to_le_bytes());
    trunc_skip.extend_from_slice(b"short");
    assert_eq!(
        decompress_zstd(&trunc_skip, 1024),
        Err(DecompressionRejectReason::CorruptPayload)
    );
    let big_260: Vec<u8> = vec![b'x'; 260];
    let frame_fcs1: Vec<u8> = build_zstd_raw_frame(&big_260, 1, false, false);
    assert_eq!(decompress_zstd(&frame_fcs1, 1024), Ok(big_260.clone()));
    let frame_fcs2: Vec<u8> = build_zstd_raw_frame(b"hello", 2, true, false);
    assert_eq!(decompress_zstd(&frame_fcs2, 1024), Ok(b"hello".to_vec()));
    let frame_fcs3: Vec<u8> = build_zstd_raw_frame(b"world!", 3, false, true);
    assert_eq!(decompress_zstd(&frame_fcs3, 1024), Ok(b"world!".to_vec()));
    let mut bad_cksum: Vec<u8> = frame_fcs3.clone();
    let last_idx: usize = bad_cksum.len() - 1;
    bad_cksum[last_idx] ^= 0xFF;
    assert_eq!(
        decompress_zstd(&bad_cksum, 1024),
        Err(DecompressionRejectReason::CorruptPayload)
    );
    let rle_fcs_bomb: Vec<u8> = build_zstd_rle_frame(b'A', 100, Some(5000));
    assert_eq!(
        decompress_zstd(&rle_fcs_bomb, 1024),
        Err(DecompressionRejectReason::ZipBomb)
    );
    let rle_stream_bomb: Vec<u8> = build_zstd_rle_frame(b'A', 2048, None);
    assert_eq!(
        decompress_zstd(&rle_stream_bomb, 1024),
        Err(DecompressionRejectReason::ZipBomb)
    );
    let raw_stream_bomb: Vec<u8> = build_zstd_raw_frame(&[b'B'; 64], 0, false, false);
    assert_eq!(
        decompress_zstd(&raw_stream_bomb, 32),
        Err(DecompressionRejectReason::ZipBomb)
    );
    let mut fcs_mismatch: Vec<u8> = build_zstd_rle_frame(b'A', 10, Some(12));
    assert_eq!(
        decompress_zstd(&fcs_mismatch, 1024),
        Err(DecompressionRejectReason::CorruptPayload)
    );
    fcs_mismatch.clear();
    let mut reserved_bit: Vec<u8> = Vec::new();
    reserved_bit.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
    reserved_bit.push(0x08);
    assert_eq!(
        decompress_zstd(&reserved_bit, 1024),
        Err(DecompressionRejectReason::CorruptPayload)
    );
    let mut dict_frame: Vec<u8> = Vec::new();
    dict_frame.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
    dict_frame.push(0x21);
    assert_eq!(
        decompress_zstd(&dict_frame, 1024),
        Err(DecompressionRejectReason::UnsupportedEncoding)
    );
    let mut compressed_blk: Vec<u8> = Vec::new();
    compressed_blk.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
    compressed_blk.push(0x00);
    compressed_blk.push(0x00);
    let comp_hdr: u32 = 1u32 | (2u32 << 1) | (4u32 << 3);
    compressed_blk.extend_from_slice(&comp_hdr.to_le_bytes()[..3]);
    assert_eq!(
        decompress_zstd(&compressed_blk, 1024),
        Err(DecompressionRejectReason::UnsupportedEncoding)
    );
    let mut reserved_blk: Vec<u8> = Vec::new();
    reserved_blk.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
    reserved_blk.push(0x00);
    reserved_blk.push(0x00);
    let res_hdr: u32 = 1u32 | (3u32 << 1) | (4u32 << 3);
    reserved_blk.extend_from_slice(&res_hdr.to_le_bytes()[..3]);
    assert_eq!(
        decompress_zstd(&reserved_blk, 1024),
        Err(DecompressionRejectReason::CorruptPayload)
    );
    let mut oversized_blk: Vec<u8> = Vec::new();
    oversized_blk.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
    oversized_blk.push(0x00);
    oversized_blk.push(0x00);
    let big_hdr: u32 = 1u32 | (((ZSTD_MAX_BLOCK_SIZE + 1) as u32) << 3);
    oversized_blk.extend_from_slice(&big_hdr.to_le_bytes()[..3]);
    assert_eq!(
        decompress_zstd(&oversized_blk, 1024 * 1024),
        Err(DecompressionRejectReason::CorruptPayload)
    );
    let mut two_blocks: Vec<u8> = Vec::new();
    two_blocks.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
    two_blocks.push(0x00);
    two_blocks.push(0x00);
    let first_hdr: u32 = 3u32 << 3;
    two_blocks.extend_from_slice(&first_hdr.to_le_bytes()[..3]);
    two_blocks.extend_from_slice(b"foo");
    let second_hdr: u32 = 1u32 | (3u32 << 3);
    two_blocks.extend_from_slice(&second_hdr.to_le_bytes()[..3]);
    two_blocks.extend_from_slice(b"bar");
    assert_eq!(decompress_zstd(&two_blocks, 1024), Ok(b"foobar".to_vec()));
    let mut missing_window: Vec<u8> = Vec::new();
    missing_window.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
    missing_window.push(0x00);
    assert_eq!(
        decompress_zstd(&missing_window, 1024),
        Err(DecompressionRejectReason::CorruptPayload)
    );
    let mut missing_fhd: Vec<u8> = Vec::new();
    missing_fhd.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
    assert_eq!(
        decompress_zstd(&missing_fhd, 1024),
        Err(DecompressionRejectReason::CorruptPayload)
    );
    let mut trunc_fcs0: Vec<u8> = Vec::new();
    trunc_fcs0.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
    trunc_fcs0.push(0x20);
    assert_eq!(
        decompress_zstd(&trunc_fcs0, 1024),
        Err(DecompressionRejectReason::CorruptPayload)
    );
    let mut trunc_fcs1: Vec<u8> = Vec::new();
    trunc_fcs1.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
    trunc_fcs1.push(0x60);
    trunc_fcs1.push(0x01);
    assert_eq!(
        decompress_zstd(&trunc_fcs1, 1024),
        Err(DecompressionRejectReason::CorruptPayload)
    );
    let mut trunc_fcs3: Vec<u8> = Vec::new();
    trunc_fcs3.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
    trunc_fcs3.push(0xE0);
    trunc_fcs3.extend_from_slice(&[0x01, 0x02]);
    assert_eq!(
        decompress_zstd(&trunc_fcs3, 1024),
        Err(DecompressionRejectReason::CorruptPayload)
    );
    let mut trunc_blk_hdr: Vec<u8> = Vec::new();
    trunc_blk_hdr.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
    trunc_blk_hdr.push(0x00);
    trunc_blk_hdr.push(0x00);
    trunc_blk_hdr.push(0x01);
    assert_eq!(
        decompress_zstd(&trunc_blk_hdr, 1024),
        Err(DecompressionRejectReason::CorruptPayload)
    );
    let mut trunc_raw_blk: Vec<u8> = Vec::new();
    trunc_raw_blk.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
    trunc_raw_blk.push(0x00);
    trunc_raw_blk.push(0x00);
    let raw10_hdr: u32 = 1u32 | (10u32 << 3);
    trunc_raw_blk.extend_from_slice(&raw10_hdr.to_le_bytes()[..3]);
    trunc_raw_blk.extend_from_slice(b"abc");
    assert_eq!(
        decompress_zstd(&trunc_raw_blk, 1024),
        Err(DecompressionRejectReason::CorruptPayload)
    );
    let mut trunc_rle_blk: Vec<u8> = Vec::new();
    trunc_rle_blk.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
    trunc_rle_blk.push(0x00);
    trunc_rle_blk.push(0x00);
    let rle10_hdr: u32 = 1u32 | (1u32 << 1) | (10u32 << 3);
    trunc_rle_blk.extend_from_slice(&rle10_hdr.to_le_bytes()[..3]);
    assert_eq!(
        decompress_zstd(&trunc_rle_blk, 1024),
        Err(DecompressionRejectReason::CorruptPayload)
    );
    let bad_chain: EncodingChain = ([None; MAX_ALLOWED_CHAIN_DEPTH], 1);
    assert_eq!(
        decompress_chain(b"abc", &bad_chain, 1024),
        Err(DecompressionRejectReason::CorruptPayload)
    );
}

#[test]
fn decompression_bypass_scoping_monitor_observer_and_rewrite_edge_cases() {
    let observer: Arc<RecordingObserver> = Arc::new(RecordingObserver::new());
    let mut cfg: DecompressionConfig = DecompressionConfig::default()
        .with_mode(DecompressionMode::Monitor)
        .with_initially_enabled(false)
        .with_allowed_methods(METHOD_MASK_MUTATING);
    cfg.set_include_prefixes(vec!["/api/".to_owned()]);
    cfg.set_exclude_paths(vec!["/api/raw".to_owned()]);
    cfg.set_exclude_prefixes(vec!["/api/stream".to_owned()]);
    let engine: DecompressionEngine =
        DecompressionEngine::compile_with_observer(cfg, observer.clone()).unwrap();
    assert!(!engine.is_enabled());
    let mut ctx_off: Context = make_ctx(
        Method::Post,
        "/api/upload",
        &[("content-encoding", "gzip")],
        encode_gzip(b"abc"),
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_off),
        DecompressionDecision::BypassedKillSwitch
    );
    engine.enable();
    assert!(engine.is_enabled());
    let mut ctx_empty_body: Context = make_ctx(
        Method::Post,
        "/api/upload",
        &[("content-encoding", "gzip")],
        Vec::new(),
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_empty_body),
        DecompressionDecision::Skipped
    );
    let mut ctx_no_hdrs: Context = make_ctx(
        Method::Post,
        "/api/upload",
        &[],
        b"raw".to_vec(),
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_no_hdrs),
        DecompressionDecision::Skipped
    );
    let mut ctx_get: Context = make_ctx(
        Method::Get,
        "/api/upload",
        &[("content-encoding", "gzip")],
        encode_gzip(b"abc"),
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_get),
        DecompressionDecision::Skipped
    );
    let mut ctx_excl_exact: Context = make_ctx(
        Method::Post,
        "/api/raw",
        &[("content-encoding", "gzip")],
        encode_gzip(b"abc"),
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_excl_exact),
        DecompressionDecision::Skipped
    );
    let mut ctx_excl_pref: Context = make_ctx(
        Method::Post,
        "/api/stream/live",
        &[("content-encoding", "gzip")],
        encode_gzip(b"abc"),
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_excl_pref),
        DecompressionDecision::Skipped
    );
    let mut ctx_outside_inc: Context = make_ctx(
        Method::Post,
        "/public/upload",
        &[("content-encoding", "gzip")],
        encode_gzip(b"abc"),
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_outside_inc),
        DecompressionDecision::Skipped
    );
    let mut ctx_no_ce: Context = make_ctx(
        Method::Post,
        "/api/upload",
        &[("x-other", "1")],
        b"plain".to_vec(),
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_no_ce),
        DecompressionDecision::Skipped
    );
    let mut ctx_identity: Context = make_ctx(
        Method::Post,
        "/api/upload",
        &[("Content-Encoding", "identity")],
        b"plain".to_vec(),
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_identity),
        DecompressionDecision::Skipped
    );
    let compressed: Vec<u8> = encode_gzip(b"monitor-body");
    let mut ctx_mon_ok: Context = make_ctx(
        Method::Post,
        "/api/upload",
        &[("content-encoding", "gzip")],
        compressed.clone(),
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_mon_ok),
        DecompressionDecision::Monitored(None)
    );
    assert_eq!(ctx_mon_ok.get_request().get_body(), &compressed);
    let mut ctx_mon_err: Context = make_ctx(
        Method::Post,
        "/api/upload",
        &[("content-encoding", "gzip")],
        b"bad-gzip".to_vec(),
        HttpVersion::Http1_1,
    );
    assert_eq!(
        engine.evaluate_request(&mut ctx_mon_err),
        DecompressionDecision::Monitored(Some(DecompressionRejectReason::CorruptPayload))
    );
    let events: Vec<DecompressionEvent> = observer.snapshot();
    assert_eq!(events.len(), 2);
    assert_eq!(
        events[0].get_decision(),
        DecompressionDecision::Monitored(None)
    );
    assert_eq!(events[0].get_path(), "/api/upload");
    assert_eq!(events[0].get_method(), &Method::Post);
    assert_eq!(events[0].get_bytes_in(), compressed.len());
    assert_eq!(events[0].get_bytes_out(), 12);
    assert_eq!(
        events[1].get_decision(),
        DecompressionDecision::Monitored(Some(DecompressionRejectReason::CorruptPayload))
    );
    engine.disable();
    assert!(!engine.is_enabled());
    let mut empty_cl_headers: RequestHeaders = RequestHeaders::default();
    let _: Option<VecDeque<String>> =
        empty_cl_headers.insert(CONTENT_LENGTH.to_owned(), VecDeque::new());
    rewrite_decompressed_headers(&mut empty_cl_headers, 77);
    assert_eq!(
        empty_cl_headers
            .get(CONTENT_LENGTH)
            .and_then(|v: &VecDeque<String>| v.front())
            .map(String::as_str),
        Some("77")
    );
    let engine_ref: DecompressionEngine = engine.clone();
    let handle: thread::JoinHandle<()> = thread::spawn(move || {
        let mut ctx_bg: Context = make_ctx(
            Method::Get,
            "/api/upload",
            &[],
            Vec::new(),
            HttpVersion::Http1_1,
        );
        let _: DecompressionDecision = engine_ref.evaluate_request(&mut ctx_bg);
    });
    handle.join().unwrap();
    assert!(engine.metrics().get_skipped() >= 10);
}

#[test]
fn decompression_wire_responses_h1_head_h2_and_global_plugin_hook() {
    let rt: Runtime = Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        assert!(!DecompressionPlugin::is_initialized());
        assert!(DecompressionPlugin::engine().is_none());
        assert!(!DecompressionPlugin::is_enabled());
        assert!(DecompressionPlugin::metrics().is_none());
        DecompressionPlugin::enable();
        DecompressionPlugin::disable();
        let (mut stream_uninit, _client_uninit): (Stream, TcpStream) =
            make_connected_stream_pair().await;
        let mut ctx_uninit: Context = make_ctx(
            Method::Post,
            "/upload",
            &[("content-encoding", "gzip")],
            b"bad".to_vec(),
            HttpVersion::Http1_1,
        );
        assert_eq!(
            DecompressionRequestHook::try_handle_sync(&mut stream_uninit, &mut ctx_uninit),
            Some(Status::Continue)
        );
        let hook_uninit: DecompressionRequestHook =
            DecompressionRequestHook::new(&mut stream_uninit, &mut ctx_uninit).await;
        assert_eq!(
            hook_uninit
                .handle(&mut stream_uninit, &mut ctx_uninit)
                .await,
            Status::Continue
        );
        let standalone: DecompressionEngine = DecompressionEngine::compile(
            DecompressionConfig::default()
                .with_max_decompressed_bytes(128)
                .with_diagnostic_header("x-decomp-reject"),
        )
        .unwrap();
        for (reason, is_head, expected_prefix) in [
            (DecompressionRejectReason::ZipBomb, false, WIRE_STATUS_413),
            (DecompressionRejectReason::ZipBomb, true, WIRE_STATUS_413),
            (
                DecompressionRejectReason::UnsupportedEncoding,
                false,
                WIRE_STATUS_415,
            ),
            (
                DecompressionRejectReason::UnsupportedEncoding,
                true,
                WIRE_STATUS_415,
            ),
            (
                DecompressionRejectReason::CorruptPayload,
                false,
                WIRE_STATUS_400,
            ),
            (
                DecompressionRejectReason::CorruptPayload,
                true,
                WIRE_STATUS_400,
            ),
        ] {
            let (mut stream, mut client): (Stream, TcpStream) = make_connected_stream_pair().await;
            let method: Method = if is_head { Method::Head } else { Method::Post };
            let mut ctx: Context =
                make_ctx(method, "/upload", &[], Vec::new(), HttpVersion::Http1_1);
            standalone
                .write_reject_response(&mut stream, &mut ctx, reason)
                .await;
            drop(stream);
            let mut received: Vec<u8> = Vec::new();
            let _: usize = client.read_to_end(&mut received).await.unwrap();
            let text: &str = from_utf8(&received).unwrap();
            assert!(text.starts_with(expected_prefix));
            assert!(text.contains("x-decomp-reject:"));
            if is_head {
                assert!(text.ends_with("\r\n\r\n"));
            }
        }
        let no_diag_engine: DecompressionEngine =
            DecompressionEngine::compile(DecompressionConfig::default()).unwrap();
        for (reason, expected_code) in [
            (DecompressionRejectReason::ZipBomb, "413"),
            (DecompressionRejectReason::UnsupportedEncoding, "415"),
            (DecompressionRejectReason::CorruptPayload, "400"),
        ] {
            let (mut stream, mut client): (Stream, TcpStream) = make_connected_stream_pair().await;
            let mut ctx: Context =
                make_ctx(Method::Post, "/upload", &[], Vec::new(), HttpVersion::Http2);
            standalone
                .write_reject_response(&mut stream, &mut ctx, reason)
                .await;
            drop(stream);
            let mut received: Vec<u8> = Vec::new();
            let _: usize = client.read_to_end(&mut received).await.unwrap();
            let text: &str = from_utf8(&received).unwrap();
            assert!(text.contains(expected_code));
            assert!(text.contains("x-decomp-reject"));
            let (mut stream2, mut client2): (Stream, TcpStream) =
                make_connected_stream_pair().await;
            let mut ctx2: Context =
                make_ctx(Method::Post, "/upload", &[], Vec::new(), HttpVersion::Http3);
            no_diag_engine
                .write_reject_response(&mut stream2, &mut ctx2, reason)
                .await;
            drop(stream2);
            let mut received2: Vec<u8> = Vec::new();
            let _: usize = client2.read_to_end(&mut received2).await.unwrap();
            assert!(from_utf8(&received2).unwrap().contains(expected_code));
        }
        let obs: Arc<RecordingObserver> = Arc::new(RecordingObserver::new());
        let installed: DecompressionEngine = DecompressionPlugin::init_with_observer(
            DecompressionConfig::default().with_max_decompressed_bytes(256),
            obs,
        )
        .unwrap();
        assert!(DecompressionPlugin::is_initialized());
        assert!(DecompressionPlugin::engine().is_some());
        assert!(DecompressionPlugin::is_enabled());
        assert!(DecompressionPlugin::metrics().is_some());
        assert_eq!(
            DecompressionPlugin::init(DecompressionConfig::default()).err(),
            Some(DecompressionError::AlreadyInitialized)
        );
        DecompressionPlugin::disable();
        assert!(!DecompressionPlugin::is_enabled());
        DecompressionPlugin::enable();
        assert!(DecompressionPlugin::is_enabled());
        let (mut stream_ok, _client_ok): (Stream, TcpStream) = make_connected_stream_pair().await;
        let mut ctx_ok: Context = make_ctx(
            Method::Post,
            "/upload",
            &[("content-encoding", "gzip")],
            encode_gzip(b"hello world"),
            HttpVersion::Http1_1,
        );
        assert_eq!(
            DecompressionRequestHook::try_handle_sync(&mut stream_ok, &mut ctx_ok),
            Some(Status::Continue)
        );
        assert_eq!(ctx_ok.get_request().get_body(), b"hello world");
        let (mut stream_rej, mut client_rej): (Stream, TcpStream) =
            make_connected_stream_pair().await;
        let mut ctx_rej: Context = make_ctx(
            Method::Post,
            "/upload",
            &[("content-encoding", "unknown-enc")],
            b"abc".to_vec(),
            HttpVersion::Http1_1,
        );
        assert_eq!(
            DecompressionRequestHook::try_handle_sync(&mut stream_rej, &mut ctx_rej),
            None
        );
        let hook_rej: DecompressionRequestHook =
            DecompressionRequestHook::new(&mut stream_rej, &mut ctx_rej).await;
        assert_eq!(
            hook_rej.handle(&mut stream_rej, &mut ctx_rej).await,
            Status::Reject
        );
        drop(stream_rej);
        let mut rej_bytes: Vec<u8> = Vec::new();
        let _: usize = client_rej.read_to_end(&mut rej_bytes).await.unwrap();
        assert!(from_utf8(&rej_bytes).unwrap().starts_with(WIRE_STATUS_415));
        let (mut stream_direct, mut client_direct): (Stream, TcpStream) =
            make_connected_stream_pair().await;
        let mut ctx_direct: Context = make_ctx(
            Method::Post,
            "/upload",
            &[("content-encoding", "gzip")],
            b"corrupt".to_vec(),
            HttpVersion::Http1_1,
        );
        let hook_direct: DecompressionRequestHook =
            DecompressionRequestHook::new(&mut stream_direct, &mut ctx_direct).await;
        assert_eq!(
            hook_direct
                .handle(&mut stream_direct, &mut ctx_direct)
                .await,
            Status::Reject
        );
        drop(stream_direct);
        let mut direct_bytes: Vec<u8> = Vec::new();
        let _: usize = client_direct.read_to_end(&mut direct_bytes).await.unwrap();
        assert!(
            from_utf8(&direct_bytes)
                .unwrap()
                .starts_with(WIRE_STATUS_400)
        );
        let (mut stream_pass, _client_pass): (Stream, TcpStream) =
            make_connected_stream_pair().await;
        let mut ctx_pass: Context =
            make_ctx(Method::Get, "/ping", &[], Vec::new(), HttpVersion::Http1_1);
        let hook_pass: DecompressionRequestHook =
            DecompressionRequestHook::new(&mut stream_pass, &mut ctx_pass).await;
        assert_eq!(
            hook_pass.handle(&mut stream_pass, &mut ctx_pass).await,
            Status::Continue
        );
        assert!(installed.metrics().get_decompressed() >= 1);
        let all_on: (bool, bool, bool, bool) = (true, true, true, true);
        let all_off: (bool, bool, bool, bool) = (false, false, false, false);
        assert!(parse_encoding_token("xx", all_on).is_err());
        assert!(parse_encoding_token("bx", all_on).is_err());
        assert!(parse_encoding_token("abcd", all_on).is_err());
        assert!(parse_encoding_token("xxxxxx", all_on).is_err());
        assert!(parse_encoding_token("x-gzip", all_off).is_err());
        assert!(parse_encoding_token("xxxxxxx", all_on).is_err());
        assert!(parse_encoding_token("xxxxxxxx", all_on).is_err());
        assert!(decompress_deflate(&[0x78], 64).is_err());
        assert!(decompress_deflate(&[0x78, 0x9C, 0xFF], 64).is_err());
        let bomb_raw: Vec<u8> = encode_raw_deflate(&vec![b'A'; 512]);
        assert_eq!(
            decompress_deflate(&bomb_raw, 100),
            Err(DecompressionRejectReason::ZipBomb)
        );
        let mut ctx_no_hdrs: Context = Context::default();
        ctx_no_hdrs
            .get_mut_request()
            .set_method(Method::Post)
            .set_path("/upload".to_owned())
            .set_body(b"nonempty".to_vec());
        assert_eq!(
            installed.evaluate_request(&mut ctx_no_hdrs),
            DecompressionDecision::Skipped
        );
        let mut ctx_mixed_same_len: Context = make_ctx(
            Method::Post,
            "/upload",
            &[("x-custom-hdr-123", "1"), ("Content-Encoding", "gzip")],
            encode_gzip(b"hello"),
            HttpVersion::Http1_1,
        );
        assert!(matches!(
            installed.evaluate_request(&mut ctx_mixed_same_len),
            DecompressionDecision::Decompressed
        ));
        let mut ctx_ka: Context = make_ctx(
            Method::Post,
            "/upload",
            &[("content-encoding", "gzip")],
            encode_gzip(b"first"),
            HttpVersion::Http1_1,
        );
        let _: DecompressionDecision = installed.evaluate_request(&mut ctx_ka);
        ctx_ka.get_mut_request().set_body(encode_gzip(b"second"));
        ctx_ka.get_mut_request().get_mut_headers().insert(
            CONTENT_ENCODING.to_owned(),
            VecDeque::from(["gzip".to_owned()]),
        );
        let _: DecompressionDecision = installed.evaluate_request(&mut ctx_ka);
        let shared_dec: ArcAnySendSync = Arc::clone(
            ctx_ka
                .get_attributes()
                .get(ATTR_DECOMPRESSION_DECISION_MAP_KEY)
                .unwrap(),
        );
        ctx_ka.get_mut_request().set_body(encode_gzip(b"third"));
        ctx_ka.get_mut_request().get_mut_headers().insert(
            CONTENT_ENCODING.to_owned(),
            VecDeque::from(["gzip".to_owned()]),
        );
        let _: DecompressionDecision = installed.evaluate_request(&mut ctx_ka);
        drop(shared_dec);
        let _: Option<ArcAnySendSync> = ctx_ka.get_mut_attributes().insert(
            ATTR_DECOMPRESSION_DECISION_MAP_KEY.to_owned(),
            Arc::new(1u8),
        );
        ctx_ka.get_mut_request().set_body(encode_gzip(b"fourth"));
        ctx_ka.get_mut_request().get_mut_headers().insert(
            CONTENT_ENCODING.to_owned(),
            VecDeque::from(["gzip".to_owned()]),
        );
        let _: DecompressionDecision = installed.evaluate_request(&mut ctx_ka);

        let mut cfg_root: DecompressionConfig = DecompressionConfig::default();
        cfg_root
            .set_include_prefixes(vec!["/".to_owned()])
            .set_exclude_prefixes(vec!["/".to_owned()]);
        let eng_root: DecompressionEngine = DecompressionEngine::compile(cfg_root).unwrap();
        let mut ctx_r: Context = Context::default();
        ctx_r.get_mut_request().set_path("/any".to_owned());
        ctx_r.get_mut_request().set_body(b"x".to_vec());
        ctx_r.get_mut_request().get_mut_headers().insert(
            "x-content-foobar".to_owned(),
            VecDeque::from(["v".to_owned()]),
        );
        assert_eq!(
            eng_root.evaluate_request(&mut ctx_r),
            DecompressionDecision::Skipped
        );

        let mut cfg_inc: DecompressionConfig = DecompressionConfig::default();
        cfg_inc
            .set_include_prefixes(vec!["/api".to_owned()])
            .set_exclude_paths(vec!["/healthz".to_owned()]);
        let eng_inc: DecompressionEngine = DecompressionEngine::compile(cfg_inc).unwrap();
        for p in ["/", "/zzz", "/about", "/help"] {
            let mut ctx_m: Context = Context::default();
            ctx_m.get_mut_request().set_path(p.to_owned());
            ctx_m.get_mut_request().set_body(b"x".to_vec());
            ctx_m.get_mut_request().get_mut_headers().insert(
                "x-content-foobar".to_owned(),
                VecDeque::from(["v".to_owned()]),
            );
            assert_eq!(
                eng_inc.evaluate_request(&mut ctx_m),
                DecompressionDecision::Skipped
            );
        }

        let mut cfg_ri: DecompressionConfig = DecompressionConfig::default();
        cfg_ri.set_include_prefixes(vec!["/".to_owned()]);
        let eng_ri: DecompressionEngine = DecompressionEngine::compile(cfg_ri).unwrap();
        let mut ctx_ri: Context = Context::default();
        ctx_ri.get_mut_request().set_path("/any".to_owned());
        ctx_ri.get_mut_request().set_body(b"x".to_vec());
        ctx_ri.get_mut_request().get_mut_headers().insert(
            "x-content-foobar".to_owned(),
            VecDeque::from(["v".to_owned()]),
        );
        assert_eq!(
            eng_ri.evaluate_request(&mut ctx_ri),
            DecompressionDecision::Skipped
        );

        let mut ctx_empty: Context = Context::default();
        assert!(DecompressionPlugin::decision(&ctx_empty).is_none());
        ctx_empty.set_attribute("other", 1u8);
        assert!(DecompressionPlugin::decision(&ctx_empty).is_none());
        put_pending_reject(&mut ctx_empty, DecompressionRejectReason::CorruptPayload);
        put_pending_reject(&mut ctx_empty, DecompressionRejectReason::ZipBomb);
        assert_eq!(
            take_pending_reject(&mut ctx_empty),
            Some(DecompressionRejectReason::ZipBomb)
        );
        let shared_p: ArcAnySendSync = ctx_empty
            .get_attributes()
            .get(ATTR_DECOMPRESSION_PENDING_REJECT_MAP_KEY)
            .unwrap()
            .clone();
        put_pending_reject(
            &mut ctx_empty,
            DecompressionRejectReason::UnsupportedEncoding,
        );
        drop(shared_p);
        let shared_p2: ArcAnySendSync = ctx_empty
            .get_attributes()
            .get(ATTR_DECOMPRESSION_PENDING_REJECT_MAP_KEY)
            .unwrap()
            .clone();
        assert_eq!(
            take_pending_reject(&mut ctx_empty),
            Some(DecompressionRejectReason::UnsupportedEncoding)
        );
        drop(shared_p2);
        let mut cfg_large_ex: DecompressionConfig = DecompressionConfig::default();
        cfg_large_ex.set_exclude_paths((0..12usize).map(|i: usize| format!("/ex-{i}")).collect());
        let eng_large_ex: DecompressionEngine = DecompressionEngine::compile(cfg_large_ex).unwrap();
        let mut ctx_le: Context = Context::default();
        ctx_le.get_mut_request().set_path("/env".to_owned());
        ctx_le.get_mut_request().set_body(b"x".to_vec());
        ctx_le
            .get_mut_request()
            .get_mut_headers()
            .insert("x-other".to_owned(), VecDeque::from(["v".to_owned()]));
        assert_eq!(
            eng_large_ex.evaluate_request(&mut ctx_le),
            DecompressionDecision::Skipped
        );

        let _: Option<ArcAnySendSync> = ctx_empty.get_mut_attributes().insert(
            ATTR_DECOMPRESSION_PENDING_REJECT_MAP_KEY.to_owned(),
            Arc::new(1u8),
        );
        assert!(take_pending_reject(&mut ctx_empty).is_none());
        let _: Option<ArcAnySendSync> = ctx_empty.get_mut_attributes().insert(
            ATTR_DECOMPRESSION_PENDING_REJECT_MAP_KEY.to_owned(),
            Arc::new(1u8),
        );
        put_pending_reject(&mut ctx_empty, DecompressionRejectReason::CorruptPayload);
        let _: Option<DecompressionRejectReason> = take_pending_reject(&mut ctx_empty);

        let mut ctx_large: Context = Context::default();
        for i in 0..20usize {
            ctx_large.set_attribute(format!("k_{i}"), i);
        }
        assert!(DecompressionPlugin::decision(&ctx_large).is_none());
        store_decision_record(
            &mut ctx_large,
            DecompressionDecisionRecord {
                decision: DecompressionDecision::Skipped,
                bytes_in: 0,
                bytes_out: 0,
                layers: 0,
            },
        );
        assert!(DecompressionPlugin::decision(&ctx_large).is_some());
        put_pending_reject(&mut ctx_large, DecompressionRejectReason::ZipBomb);
        assert_eq!(
            take_pending_reject(&mut ctx_large),
            Some(DecompressionRejectReason::ZipBomb)
        );

        assert!(parse_gzip_header(&[0x00u8; 20]).is_none());
        assert!(
            parse_gzip_header(&[
                0x1F, 0x00, 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            ])
            .is_none()
        );
        assert!(
            parse_gzip_header(&[
                0x1F, 0x8B, 0x09, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            ])
            .is_none()
        );
        assert!(
            parse_gzip_header(&[
                0x1F, 0x8B, 0x08, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            ])
            .is_none()
        );
        assert!(
            parse_gzip_header(&[
                0x1F, 0x8B, 0x08, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            ])
            .is_none()
        );
        assert!(
            parse_gzip_header(&[
                0x1F, 0x8B, 0x08, 0x04, 0, 0, 0, 0, 0, 0, 0xFF, 0x00, 0, 0, 0, 0, 0, 0, 0, 0
            ])
            .is_none()
        );
        assert!(
            parse_gzip_header(&[
                0x1F, 0x8B, 0x08, 0x08, 0, 0, 0, 0, 0, 0, b'a', b'b', 0, 0, 0, 0, 0, 0, 0, 0
            ])
            .is_none()
        );
        assert!(
            parse_gzip_header(&[
                0x1F, 0x8B, 0x08, 0x10, 0, 0, 0, 0, 0, 0, b'c', b'd', 0, 0, 0, 0, 0, 0, 0, 0
            ])
            .is_none()
        );
        assert!(
            parse_gzip_header(&[
                0x1F, 0x8B, 0x08, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            ])
            .is_none()
        );

        let base_gz: Vec<u8> = encode_gzip(b"hello-world");
        let raw_deflate: &[u8] = &base_gz[10..base_gz.len() - 8];
        let trailer: &[u8] = &base_gz[base_gz.len() - 8..];
        let mut with_opts: Vec<u8> = vec![0x1F, 0x8B, 0x08, 0x1C, 0, 0, 0, 0, 0, 0];
        with_opts.extend_from_slice(&[2, 0, b'x', b'y']);
        with_opts.extend_from_slice(b"name.txt\0");
        with_opts.extend_from_slice(b"comment\0");
        with_opts.extend_from_slice(raw_deflate);
        with_opts.extend_from_slice(trailer);
        assert_eq!(decompress_gzip(&with_opts, 1024).unwrap(), b"hello-world");

        let mut with_fhcrc: Vec<u8> = vec![0x1F, 0x8B, 0x08, 0x02, 0, 0, 0, 0, 0, 0];
        let mut hcrc: Crc = Crc::new();
        hcrc.update(&with_fhcrc);
        let crc16: u16 = (hcrc.sum() & 0xFFFF) as u16;
        with_fhcrc.extend_from_slice(&crc16.to_le_bytes());
        with_fhcrc.extend_from_slice(raw_deflate);
        with_fhcrc.extend_from_slice(trailer);
        assert_eq!(decompress_gzip(&with_fhcrc, 1024).unwrap(), b"hello-world");
        assert_eq!(
            decompress_gzip(&with_fhcrc, 4),
            Err(DecompressionRejectReason::ZipBomb)
        );
        let mut bad_fhcrc: Vec<u8> = with_fhcrc.clone();
        bad_fhcrc[10] ^= 0xFF;
        assert_eq!(
            decompress_gzip(&bad_fhcrc, 1024),
            Err(DecompressionRejectReason::CorruptPayload)
        );

        let exact_probe_ok: &[u8] = &[
            0x00, 0x02, 0x00, 0xFD, 0xFF, b'a', b'b', 0x01, 0x00, 0x00, 0xFF, 0xFF,
        ];
        let mut dec_exact: Decompress = Decompress::new(false);
        assert_eq!(
            inflate_reusable_bounded(&mut dec_exact, false, exact_probe_ok, 2, 2)
                .unwrap()
                .0,
            b"ab"
        );
        let exact_probe_err: &[u8] = &[0x00, 0x02, 0x00, 0xFD, 0xFF, b'a', b'b', 0x06];
        assert_eq!(
            inflate_reusable_bounded(&mut dec_exact, false, exact_probe_err, 2, 2),
            Err(DecompressionRejectReason::CorruptPayload)
        );

        let mut ce_two_hdrs: RequestHeaders = RequestHeaders::default();
        let _: Option<VecDeque<String>> = ce_two_hdrs.insert(
            "Content-Encoding".to_owned(),
            VecDeque::from(["gzip".to_owned()]),
        );
        let _: Option<VecDeque<String>> = ce_two_hdrs.insert(
            "content-encoding".to_owned(),
            VecDeque::from(["deflate".to_owned()]),
        );
        let mut ctx_mixed_both: Context = make_ctx(
            Method::Post,
            "/upload",
            &[
                ("content-encoding", "gzip"),
                ("Content-Encoding", "identity"),
            ],
            encode_gzip(b"both"),
            HttpVersion::Http1_1,
        );
        assert_eq!(
            eng_large_ex.evaluate_request(&mut ctx_mixed_both),
            DecompressionDecision::Decompressed
        );
        assert!(parse_content_encoding_chain(&ce_two_hdrs, 2, (true, true, true, true)).is_ok());

        let mut multi_gz: Vec<u8> = encode_gzip(b"part1-");
        multi_gz.extend_from_slice(&encode_gzip(b"part2"));
        assert_eq!(decompress_gzip(&multi_gz, 1024).unwrap(), b"part1-");
        assert_eq!(
            decompress_gzip(&multi_gz, 4),
            Err(DecompressionRejectReason::ZipBomb)
        );

        let mut bad_crc: Vec<u8> = base_gz.clone();
        let bad_crc_idx: usize = bad_crc.len() - 8;
        bad_crc[bad_crc_idx] ^= 0xFF;
        assert_eq!(
            decompress_gzip(&bad_crc, 1024),
            Err(DecompressionRejectReason::CorruptPayload)
        );
        let mut bad_isize: Vec<u8> = base_gz.clone();
        let bad_isize_idx: usize = bad_isize.len() - 1;
        bad_isize[bad_isize_idx] ^= 0x01;
        assert_eq!(
            decompress_gzip(&bad_isize, 1024),
            Err(DecompressionRejectReason::CorruptPayload)
        );

        assert_eq!(decompress_gzip(&base_gz, 11).unwrap(), b"hello-world");
        let big_payload: Vec<u8> = vec![b'A'; 1024];
        let big_gz: Vec<u8> = encode_gzip(&big_payload);
        let mut big_bad_hint: Vec<u8> = big_gz.clone();
        let len_big: usize = big_bad_hint.len();
        big_bad_hint[len_big - 4..].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            decompress_gzip(&big_bad_hint, 2048),
            Err(DecompressionRejectReason::CorruptPayload)
        );
        let mut dec_test: Decompress = Decompress::new(false);
        assert_eq!(
            inflate_reusable_bounded(&mut dec_test, false, &[], 0, 0),
            Err(DecompressionRejectReason::CorruptPayload)
        );
        assert_eq!(
            inflate_reusable_bounded(&mut dec_test, false, &[0xFF, 0xFF], 0, 0),
            Err(DecompressionRejectReason::CorruptPayload)
        );

        let mut ce_multi: RequestHeaders = RequestHeaders::default();
        let _: Option<VecDeque<String>> = ce_multi.insert(
            CONTENT_ENCODING.to_owned(),
            VecDeque::from(["gzip".to_owned(), "deflate".to_owned()]),
        );
        assert!(parse_content_encoding_chain(&ce_multi, 2, (true, true, true, true)).is_ok());
        let mut ce_bad_ci: RequestHeaders = RequestHeaders::default();
        let _: Option<VecDeque<String>> = ce_bad_ci.insert(
            "Content-Encoding".to_owned(),
            VecDeque::from(["unknown-codec".to_owned()]),
        );
        assert_eq!(
            parse_content_encoding_chain(&ce_bad_ci, 2, (true, true, true, true)),
            Err(DecompressionRejectReason::UnsupportedEncoding)
        );

        let mut big_hdrs: RequestHeaders = RequestHeaders::default();
        for i in 0..20usize {
            let _: Option<VecDeque<String>> =
                big_hdrs.insert(format!("x-h-{i}"), VecDeque::from(["1".to_owned()]));
        }
        let _: Option<VecDeque<String>> =
            big_hdrs.insert(CONTENT_LENGTH.to_owned(), VecDeque::from(["9".to_owned()]));
        rewrite_decompressed_headers_fast(&mut big_hdrs, 42, true);
        assert_eq!(
            big_hdrs
                .get(CONTENT_LENGTH)
                .and_then(|v: &VecDeque<String>| v.front())
                .map(String::as_str),
            Some("42")
        );
    });
}
