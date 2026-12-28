use super::*;

#[test]
fn test_grpc_frame_roundtrip_compression_bounds_and_timeout_parser() {
    let raw_payload: Vec<u8> = b"protobuf-encoded-payload-hello-world".to_vec();
    let frame: GrpcFrame = GrpcFrame::new(raw_payload.clone());
    let plain_wire: Vec<u8> = frame.encode(Compress::Unknown).unwrap();
    assert_eq!(plain_wire[0], 0u8);
    let decoded_plain: GrpcFrame = GrpcFrame::decode(&plain_wire, Compress::Unknown, 1024).unwrap();
    assert_eq!(decoded_plain.get_payload(), &raw_payload);
    let gzip_wire: Vec<u8> = frame.encode(Compress::Gzip).unwrap();
    assert_eq!(gzip_wire[0], 1u8);
    let decoded_gzip: GrpcFrame = GrpcFrame::decode(&gzip_wire, Compress::Gzip, 1024).unwrap();
    assert_eq!(decoded_gzip.get_payload(), &raw_payload);
    assert_eq!(
        GrpcFrame::decode(&gzip_wire, Compress::Unknown, 1024)
            .unwrap_err()
            .get_status(),
        GrpcStatus::Unimplemented
    );
    assert_eq!(
        GrpcFrame::decode(&[2u8, 0, 0, 0, 0], Compress::Unknown, 1024)
            .unwrap_err()
            .get_status(),
        GrpcStatus::Internal
    );
    let huge_bomb: Vec<u8> = vec![b'A'; 16 * 1024];
    let bomb_wire: Vec<u8> = GrpcFrame::new(huge_bomb).encode(Compress::Gzip).unwrap();
    assert_eq!(
        GrpcFrame::decode(&bomb_wire, Compress::Gzip, 1024)
            .unwrap_err()
            .get_status(),
        GrpcStatus::ResourceExhausted
    );
    assert_eq!(
        GrpcPlugin::parse_grpc_timeout("5S"),
        Some(Duration::from_secs(5))
    );
    assert_eq!(
        GrpcPlugin::parse_grpc_timeout("250m"),
        Some(Duration::from_millis(250))
    );
    assert_eq!(GrpcPlugin::parse_grpc_timeout("bad"), None);
    assert!(GrpcPlugin::is_grpc_content_type(
        "application/grpc+proto; charset=utf-8"
    ));
    assert!(!GrpcPlugin::is_grpc_content_type("application/json"));
    assert_eq!(
        GrpcPlugin::percent_encode_grpc_message("ok %100\r\n"),
        "ok %25100%0D%0A"
    );
}

#[tokio::test]
async fn test_grpc_router_dispatch_unimplemented_and_deadline_exceeded() {
    let mut router: GrpcRouter = GrpcRouter::new();
    router.register(
        "/demo.Echo/Say",
        |payload: Vec<u8>| async move { Ok(payload) },
    );
    router.register("/demo.Echo/Slow", |_payload: Vec<u8>| async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        Ok(b"late".to_vec())
    });
    let cfg: GrpcConfig = GrpcConfig::default();
    let req_wire: Vec<u8> = GrpcFrame::new(b"ping".to_vec())
        .encode(Compress::Unknown)
        .unwrap();
    let (status, msg, body): (GrpcStatus, String, Vec<u8>) = router
        .dispatch("/demo.Echo/Say", &req_wire, Compress::Unknown, None, &cfg)
        .await;
    assert_eq!(status, GrpcStatus::Ok);
    assert!(msg.is_empty());
    let resp_frame: GrpcFrame = GrpcFrame::decode(&body, Compress::Unknown, 1024).unwrap();
    assert_eq!(resp_frame.get_payload().as_slice(), b"ping");
    let (unimpl, _, _): (GrpcStatus, String, Vec<u8>) = router
        .dispatch(
            "/demo.Echo/Missing",
            &req_wire,
            Compress::Unknown,
            None,
            &cfg,
        )
        .await;
    assert_eq!(unimpl, GrpcStatus::Unimplemented);
    let (timed_out, _, _): (GrpcStatus, String, Vec<u8>) = router
        .dispatch(
            "/demo.Echo/Slow",
            &req_wire,
            Compress::Unknown,
            Some(Duration::from_millis(20)),
            &cfg,
        )
        .await;
    assert_eq!(timed_out, GrpcStatus::DeadlineExceeded);
}

#[test]
fn test_grpc_status_error_config_and_fn_helpers() {
    let expected: [GrpcStatus; 17] = [
        GrpcStatus::Ok,
        GrpcStatus::Cancelled,
        GrpcStatus::Unknown,
        GrpcStatus::InvalidArgument,
        GrpcStatus::DeadlineExceeded,
        GrpcStatus::NotFound,
        GrpcStatus::AlreadyExists,
        GrpcStatus::PermissionDenied,
        GrpcStatus::ResourceExhausted,
        GrpcStatus::FailedPrecondition,
        GrpcStatus::Aborted,
        GrpcStatus::OutOfRange,
        GrpcStatus::Unimplemented,
        GrpcStatus::Internal,
        GrpcStatus::Unavailable,
        GrpcStatus::DataLoss,
        GrpcStatus::Unauthenticated,
    ];
    for (idx, variant) in expected.iter().enumerate() {
        let code: u8 = idx as u8;
        assert_eq!(GrpcStatus::from_code(code), *variant);
        assert_eq!(variant.code(), code);
        assert_eq!(variant.code_str(), code.to_string());
    }
    assert_eq!(GrpcStatus::from_code(99), GrpcStatus::Unknown);
    let err: GrpcError = GrpcError::new(GrpcStatus::NotFound, "item % missing");
    assert_eq!(format!("{err}"), "gRPC status 5: item % missing");
    assert_eq!(err.encoded_message(), "item %25 missing");
    let cfg: GrpcConfig = GrpcConfig::default()
        .with_max_message_size(2048)
        .with_compression(Compress::Gzip);
    assert_eq!(cfg.get_max_message_size(), 2048usize);
    assert_eq!(cfg.get_compression(), Compress::Gzip);
    let empty_req: Request = Request::default();
    assert_eq!(request_header_back(&empty_req, CONTENT_TYPE), None);
    let mut req: Request = Request::default();
    req.get_mut_headers().insert(
        CONTENT_TYPE.to_owned(),
        VecDeque::from([GRPC_CONTENT_TYPE.to_owned()]),
    );
    assert_eq!(
        request_header_back(&req, CONTENT_TYPE),
        Some(GRPC_CONTENT_TYPE)
    );
    assert_eq!(request_header_back(&req, "x-none"), None);
    assert_eq!(GrpcPlugin::parse_grpc_timeout(""), None);
    assert_eq!(GrpcPlugin::parse_grpc_timeout("S"), None);
    assert_eq!(GrpcPlugin::parse_grpc_timeout("123456789S"), None);
    assert_eq!(GrpcPlugin::parse_grpc_timeout("1aS"), None);
    assert_eq!(GrpcPlugin::parse_grpc_timeout("5X"), None);
    assert_eq!(
        GrpcPlugin::parse_grpc_timeout("1H"),
        Some(Duration::from_secs(3600))
    );
    assert_eq!(
        GrpcPlugin::parse_grpc_timeout("2M"),
        Some(Duration::from_secs(120))
    );
    assert_eq!(
        GrpcPlugin::parse_grpc_timeout("3S"),
        Some(Duration::from_secs(3))
    );
    assert_eq!(
        GrpcPlugin::parse_grpc_timeout("4m"),
        Some(Duration::from_millis(4))
    );
    assert_eq!(
        GrpcPlugin::parse_grpc_timeout("5u"),
        Some(Duration::from_micros(5))
    );
    assert_eq!(
        GrpcPlugin::parse_grpc_timeout("6n"),
        Some(Duration::from_nanos(6))
    );
    assert_eq!(GrpcPlugin::percent_encode_grpc_message("clean"), "clean");
    assert_eq!(
        GrpcPlugin::percent_encode_grpc_message("clean ascii message over 8 bytes"),
        "clean ascii message over 8 bytes"
    );
    assert_eq!(
        GrpcPlugin::percent_encode_grpc_message("1234567\nok"),
        "1234567%0Aok"
    );
    assert_eq!(
        GrpcPlugin::percent_encode_grpc_message("1234567\x7f"),
        "1234567%7F"
    );
    assert_eq!(GrpcPlugin::percent_encode_grpc_message("a\rb"), "a%0Db");
    assert_eq!(GrpcPlugin::percent_encode_grpc_message("a%b"), "a%25b");
    assert_eq!(GrpcPlugin::percent_encode_grpc_message("a%"), "a%25");
    assert!(!GrpcPlugin::is_grpc_content_type(""));
    assert!(!GrpcPlugin::is_grpc_content_type("   "));
    assert!(!GrpcPlugin::is_grpc_content_type("app"));
    assert!(GrpcPlugin::is_grpc_content_type("  application/grpc"));
    assert!(GrpcPlugin::is_grpc_content_type("APPLICATION/GRPC"));
    assert!(GrpcPlugin::is_grpc_content_type("application/grpc"));
    assert!(GrpcPlugin::is_grpc_content_type("application/grpc+proto"));
    assert!(GrpcPlugin::is_grpc_content_type(
        "application/grpc; charset=utf-8"
    ));
    assert!(GrpcPlugin::is_grpc_content_type("application/grpc   "));
    assert!(GrpcPlugin::is_grpc_content_type(
        "application/grpc  ; charset=utf-8"
    ));
    assert!(!GrpcPlugin::is_grpc_content_type("application/grpc  extra"));
    assert!(!GrpcPlugin::is_grpc_content_type("application/grpcx"));
    assert_eq!(parse_grpc_encoding(None), Compress::Unknown);
    assert_eq!(parse_grpc_encoding(Some("")), Compress::Unknown);
    assert_eq!(parse_grpc_encoding(Some("   ")), Compress::Unknown);
    assert_eq!(parse_grpc_encoding(Some("identity")), Compress::Unknown);
    assert_eq!(parse_grpc_encoding(Some("IDENTITY")), Compress::Unknown);
    assert_eq!(parse_grpc_encoding(Some("gzip")), Compress::Gzip);
    assert_eq!(parse_grpc_encoding(Some("deflate")), Compress::Deflate);
    assert_eq!(parse_grpc_encoding(Some("br")), Compress::Br);
    assert_eq!(parse_grpc_encoding(Some("invalid")), Compress::Unknown);
    let mut len_buf: [MaybeUninit<u8>; GRPC_LEN_STACK_BUF] =
        [MaybeUninit::uninit(); GRPC_LEN_STACK_BUF];
    assert_eq!(format_usize_uninit(0, &mut len_buf), b"0");
    assert_eq!(format_usize_uninit(42, &mut len_buf), b"42");
    assert_eq!(format_usize_uninit(12345, &mut len_buf), b"12345");
    assert_eq!(
        find_first_grpc_unsafe(b"0123456789abcdef_clean_payload"),
        None
    );
    assert_eq!(find_first_grpc_unsafe(b"01234567%89abcdef_dirty"), Some(8));
    assert_eq!(checked_frame_len(12).unwrap(), 12u32);
    assert_eq!(
        checked_frame_len(usize::MAX).unwrap_err().get_status(),
        GrpcStatus::ResourceExhausted
    );
    let mut ok_buf: Vec<u8> = vec![9u8, 1, 0, 0, 0, 0, 0xaa, 0xbb];
    finalize_compressed_frame(&mut ok_buf, 1, 2).unwrap();
    assert_eq!(&ok_buf[2..6], &2u32.to_be_bytes());
    let mut err_buf: Vec<u8> = vec![9u8, 1, 0, 0, 0, 0, 0xaa];
    let fin_err: GrpcError = finalize_compressed_frame(&mut err_buf, 1, usize::MAX).unwrap_err();
    assert_eq!(fin_err.get_status(), GrpcStatus::ResourceExhausted);
    assert_eq!(err_buf.len(), 1usize);
    let mut spare_vec: Vec<u8> = Vec::with_capacity(16);
    spare_vec.extend_from_slice(b"hi");
    let reused: Vec<u8> = encode_uncompressed_payload(spare_vec).unwrap();
    assert_eq!(reused, vec![0u8, 0, 0, 0, 2, b'h', b'i']);
    let exact_vec: Vec<u8> = b"hello".to_vec();
    let fresh: Vec<u8> = encode_uncompressed_payload(exact_vec).unwrap();
    assert_eq!(fresh, vec![0u8, 0, 0, 0, 5, b'h', b'e', b'l', b'l', b'o']);
    let mut stack: [MaybeUninit<u8>; GRPC_WIRE_STACK_CAP] =
        [MaybeUninit::uninit(); GRPC_WIRE_STACK_CAP];
    let wire_slice: &[u8] = format_http11_grpc_wire_stack("0", &reused, &mut stack).unwrap();
    assert!(wire_slice.len() <= GRPC_WIRE_STACK_CAP);
    let huge_body: Vec<u8> = vec![b'x'; GRPC_WIRE_STACK_CAP];
    assert!(format_http11_grpc_wire_stack("0", &huge_body, &mut stack).is_none());
    let heap_wire: Vec<u8> = build_http11_grpc_wire("0", &huge_body);
    assert!(heap_wire.len() > GRPC_WIRE_STACK_CAP);
}

#[test]
fn test_grpc_frame_decode_edges_and_decode_many() {
    let frame: GrpcFrame = GrpcFrame::new(b"hello-deflate-and-br".to_vec());
    let mut out: Vec<u8> = Vec::new();
    frame.encode_into(Compress::Unknown, &mut out).unwrap();
    assert_eq!(out[0], 0u8);
    let deflate_wire: Vec<u8> = frame.encode(Compress::Deflate).unwrap();
    let dec_deflate: GrpcFrame = GrpcFrame::decode(&deflate_wire, Compress::Deflate, 1024).unwrap();
    assert_eq!(dec_deflate.get_payload(), frame.get_payload());
    let br_wire: Vec<u8> = frame.encode(Compress::Br).unwrap();
    let dec_br: GrpcFrame = GrpcFrame::decode(&br_wire, Compress::Br, 1024).unwrap();
    assert_eq!(dec_br.get_payload(), frame.get_payload());
    assert_eq!(
        GrpcFrame::decode(&[0u8, 1, 2], Compress::Unknown, 1024)
            .unwrap_err()
            .get_status(),
        GrpcStatus::Internal
    );
    assert_eq!(
        GrpcFrame::decode(&[0u8, 0, 0, 0, 20], Compress::Unknown, 10)
            .unwrap_err()
            .get_status(),
        GrpcStatus::ResourceExhausted
    );
    assert_eq!(
        GrpcFrame::decode(&[0u8, 0, 0, 0, 10, 1, 2], Compress::Unknown, 1024)
            .unwrap_err()
            .get_status(),
        GrpcStatus::Internal
    );
    let short_gzip: Vec<u8> = vec![1u8, 0, 0, 0, 4, 1, 2, 3, 4];
    let _: GrpcFrame = GrpcFrame::decode(&short_gzip, Compress::Gzip, 1024).unwrap();
    let mut bad_magic0: Vec<u8> = vec![1u8, 0, 0, 0, 20];
    bad_magic0.extend_from_slice(&[0u8; 20]);
    let _: GrpcFrame = GrpcFrame::decode(&bad_magic0, Compress::Gzip, 1024).unwrap();
    let mut bad_magic1: Vec<u8> = vec![1u8, 0, 0, 0, 20, GZIP_MAGIC_0, 0u8];
    bad_magic1.extend_from_slice(&[0u8; 18]);
    let _: GrpcFrame = GrpcFrame::decode(&bad_magic1, Compress::Gzip, 1024).unwrap();
    let deflate_bomb_raw: Vec<u8> = vec![b'Z'; 8 * 1024];
    let deflate_bomb_wire: Vec<u8> = GrpcFrame::new(deflate_bomb_raw)
        .encode(Compress::Deflate)
        .unwrap();
    assert_eq!(
        GrpcFrame::decode(&deflate_bomb_wire, Compress::Deflate, 1024)
            .unwrap_err()
            .get_status(),
        GrpcStatus::ResourceExhausted
    );
    let empty_many: Vec<GrpcFrame> =
        GrpcFrame::decode_many(&[], Compress::Unknown, 1024, 4).unwrap();
    assert!(empty_many.is_empty());
    let f1: Vec<u8> = GrpcFrame::new(b"one".to_vec())
        .encode(Compress::Unknown)
        .unwrap();
    let f2: Vec<u8> = GrpcFrame::new(b"two".to_vec())
        .encode(Compress::Unknown)
        .unwrap();
    let mut joined: Vec<u8> = Vec::new();
    joined.extend_from_slice(&f1);
    joined.extend_from_slice(&f2);
    let many: Vec<GrpcFrame> = GrpcFrame::decode_many(&joined, Compress::Unknown, 1024, 4).unwrap();
    assert_eq!(many.len(), 2usize);
    assert_eq!(many[0].get_payload().as_slice(), b"one");
    assert_eq!(many[1].get_payload().as_slice(), b"two");
    assert_eq!(
        GrpcFrame::decode_many(&joined, Compress::Unknown, 1024, 1)
            .unwrap_err()
            .get_status(),
        GrpcStatus::ResourceExhausted
    );
}

#[tokio::test]
async fn test_grpc_router_interceptors_large_table_and_dispatch_paths() {
    let mut router: GrpcRouter = GrpcRouter::new();
    router.add_interceptor(Arc::new(RejectPathInterceptor {
        blocked_path: "/svc/Blocked",
    }));
    router.register("/svc/M1", |_p: Vec<u8>| async move { Ok(b"old".to_vec()) });
    router.register("/svc/M1", |p: Vec<u8>| async move { Ok(p) });
    assert!(router.has_method("/svc/M1"));
    assert!(!router.has_method("/svc/Absent"));
    router.register("/svc/M2", |_p: Vec<u8>| async move {
        Err(GrpcError::new(GrpcStatus::InvalidArgument, "bad % arg"))
    });
    router.register("/svc/M3", |_p: Vec<u8>| async move { Ok(vec![b'x'; 64]) });
    router.register("/svc/M4", |p: Vec<u8>| async move { Ok(p) });
    router.register("/svc/M5", |p: Vec<u8>| async move { Ok(p) });
    assert!(router.has_method("/svc/M5"));
    assert!(!router.has_method("/svc/Nope"));
    let req_wire: Vec<u8> = GrpcFrame::new(b"hi".to_vec())
        .encode(Compress::Unknown)
        .unwrap();
    let cfg: GrpcConfig = GrpcConfig::default().with_max_message_size(32);
    let (st_blk, msg_blk, _): (GrpcStatus, String, Vec<u8>) = router
        .dispatch("/svc/Blocked", &req_wire, Compress::Unknown, None, &cfg)
        .await;
    assert_eq!(st_blk, GrpcStatus::PermissionDenied);
    assert_eq!(msg_blk, "blocked %25 path");
    let (st_bad_frame, _, _): (GrpcStatus, String, Vec<u8>) = router
        .dispatch("/svc/M1", &[0u8, 1], Compress::Unknown, None, &cfg)
        .await;
    assert_eq!(st_bad_frame, GrpcStatus::Internal);
    let (st_ok_dl, _, body_ok_dl): (GrpcStatus, String, Vec<u8>) = router
        .dispatch(
            "/svc/M1",
            &req_wire,
            Compress::Unknown,
            Some(Duration::from_secs(1)),
            &cfg,
        )
        .await;
    assert_eq!(st_ok_dl, GrpcStatus::Ok);
    assert_eq!(
        GrpcFrame::decode(&body_ok_dl, Compress::Unknown, 32)
            .unwrap()
            .get_payload()
            .as_slice(),
        b"hi"
    );
    let (st_err, msg_err, _): (GrpcStatus, String, Vec<u8>) = router
        .dispatch("/svc/M2", &req_wire, Compress::Unknown, None, &cfg)
        .await;
    assert_eq!(st_err, GrpcStatus::InvalidArgument);
    assert_eq!(msg_err, "bad %25 arg");
    let (st_big, _, _): (GrpcStatus, String, Vec<u8>) = router
        .dispatch("/svc/M3", &req_wire, Compress::Unknown, None, &cfg)
        .await;
    assert_eq!(st_big, GrpcStatus::ResourceExhausted);
    let gzip_cfg: GrpcConfig = GrpcConfig::default().with_compression(Compress::Gzip);
    let (st_gz, _, body_gz): (GrpcStatus, String, Vec<u8>) = router
        .dispatch("/svc/M5", &req_wire, Compress::Unknown, None, &gzip_cfg)
        .await;
    assert_eq!(st_gz, GrpcStatus::Ok);
    assert_eq!(body_gz[0], 1u8);
    assert_eq!(
        GrpcFrame::decode(&body_gz, Compress::Gzip, 1024)
            .unwrap()
            .get_payload()
            .as_slice(),
        b"hi"
    );
}

#[tokio::test]
async fn test_grpc_plugin_and_hook_lifecycle() {
    assert!(GrpcPlugin::get().is_none());
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let mut client_tcp: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let mut stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    let mut ctx_uninit: Context = Context::default();
    assert_eq!(
        GrpcHook::try_handle_sync(&mut stream, &mut ctx_uninit),
        Some(Status::Continue)
    );
    let hook_uninit: GrpcHook = GrpcHook::new(&mut stream, &mut ctx_uninit).await;
    assert_eq!(
        hook_uninit.handle(&mut stream, &mut ctx_uninit).await,
        Status::Continue
    );
    let mut router: GrpcRouter = GrpcRouter::new();
    router.register("/echo/Small", |p: Vec<u8>| async move { Ok(p) });
    router.register(
        "/echo/Large",
        |_p: Vec<u8>| async move { Ok(vec![b'L'; 300]) },
    );
    router.register("/echo/Err", |_p: Vec<u8>| async move {
        Err(GrpcError::new(GrpcStatus::NotFound, "missing"))
    });
    let plugin: &GrpcPlugin = GrpcPlugin::init(GrpcConfig::default(), router);
    assert!(GrpcPlugin::get().is_some());
    assert!(plugin.get_router().has_method("/echo/Small"));
    assert_eq!(
        plugin.get_config().get_max_message_size(),
        DEFAULT_GRPC_MAX_MESSAGE_SIZE
    );
    let mut non_grpc: Context = Context::default();
    non_grpc.get_mut_request().get_mut_headers().insert(
        CONTENT_TYPE.to_owned(),
        VecDeque::from(["application/json".to_owned()]),
    );
    assert_eq!(
        GrpcHook::try_handle_sync(&mut stream, &mut non_grpc),
        Some(Status::Continue)
    );
    let hook_non: GrpcHook = GrpcHook::new(&mut stream, &mut non_grpc).await;
    assert_eq!(
        hook_non.handle(&mut stream, &mut non_grpc).await,
        Status::Continue
    );
    let mut get_ctx: Context = Context::default();
    get_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/echo/Small".to_owned())
        .get_mut_headers()
        .insert(
            CONTENT_TYPE.to_owned(),
            VecDeque::from([GRPC_CONTENT_TYPE.to_owned()]),
        );
    assert_eq!(GrpcHook::try_handle_sync(&mut stream, &mut get_ctx), None);
    let hook_get: GrpcHook = GrpcHook::new(&mut stream, &mut get_ctx).await;
    assert_eq!(
        hook_get.handle(&mut stream, &mut get_ctx).await,
        Status::Reject
    );
    assert_eq!(
        get_ctx.get_response().get_status_code(),
        HttpStatus::MethodNotAllowed.code()
    );
    let mut drain: [u8; 2048] = [0u8; 2048];
    let _: usize = client_tcp.read(&mut drain).await.unwrap();
    let req_wire: Vec<u8> = GrpcFrame::new(b"ok".to_vec())
        .encode(Compress::Unknown)
        .unwrap();
    let mut small_ctx: Context = Context::default();
    small_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_method(Method::Post)
        .set_path("/echo/Small".to_owned())
        .set_body(req_wire.clone())
        .get_mut_headers()
        .insert(
            CONTENT_TYPE.to_owned(),
            VecDeque::from([GRPC_CONTENT_TYPE.to_owned()]),
        );
    let hook_small: GrpcHook = GrpcHook::new(&mut stream, &mut small_ctx).await;
    assert_eq!(
        hook_small.handle(&mut stream, &mut small_ctx).await,
        Status::Reject
    );
    let n_small: usize = client_tcp.read(&mut drain).await.unwrap();
    assert!(String::from_utf8_lossy(&drain[..n_small]).contains("grpc-status: 0"));
    let mut large_ctx: Context = Context::default();
    large_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_method(Method::Post)
        .set_path("/echo/Large".to_owned())
        .set_body(req_wire.clone())
        .get_mut_headers()
        .insert(
            CONTENT_TYPE.to_owned(),
            VecDeque::from([GRPC_CONTENT_TYPE.to_owned()]),
        );
    let hook_large: GrpcHook = GrpcHook::new(&mut stream, &mut large_ctx).await;
    assert_eq!(
        hook_large.handle(&mut stream, &mut large_ctx).await,
        Status::Reject
    );
    let n_large: usize = client_tcp.read(&mut drain).await.unwrap();
    assert!(n_large > GRPC_WIRE_STACK_CAP);
    let mut h2_ctx: Context = Context::default();
    h2_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http2)
        .set_method(Method::Post)
        .set_path("/echo/Small".to_owned())
        .set_body(req_wire.clone())
        .get_mut_headers()
        .insert(
            CONTENT_TYPE.to_owned(),
            VecDeque::from([GRPC_CONTENT_TYPE.to_owned()]),
        );
    let hook_h2: GrpcHook = GrpcHook::new(&mut stream, &mut h2_ctx).await;
    assert_eq!(
        hook_h2.handle(&mut stream, &mut h2_ctx).await,
        Status::Reject
    );
    let _: usize = client_tcp.read(&mut drain).await.unwrap();
    let mut hdr_ctx: Context = Context::default();
    hdr_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_method(Method::Post)
        .set_path("/echo/Small".to_owned())
        .set_body(req_wire.clone())
        .get_mut_headers()
        .insert(
            CONTENT_TYPE.to_owned(),
            VecDeque::from([GRPC_CONTENT_TYPE.to_owned()]),
        );
    hdr_ctx.get_mut_response().set_header("x-pre", "1");
    let hook_hdr: GrpcHook = GrpcHook::new(&mut stream, &mut hdr_ctx).await;
    assert_eq!(
        hook_hdr.handle(&mut stream, &mut hdr_ctx).await,
        Status::Reject
    );
    let _: usize = client_tcp.read(&mut drain).await.unwrap();
    let mut err_ctx: Context = Context::default();
    err_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_method(Method::Post)
        .set_path("/echo/Err".to_owned())
        .set_body(req_wire)
        .get_mut_headers()
        .insert(
            CONTENT_TYPE.to_owned(),
            VecDeque::from([GRPC_CONTENT_TYPE.to_owned()]),
        );
    let hook_err: GrpcHook = GrpcHook::new(&mut stream, &mut err_ctx).await;
    assert_eq!(
        hook_err.handle(&mut stream, &mut err_ctx).await,
        Status::Reject
    );
    assert_eq!(
        err_ctx
            .get_response()
            .try_get_header_back(GRPC_MESSAGE_HEADER)
            .as_deref(),
        Some("missing")
    );
    let _: usize = client_tcp.read(&mut drain).await.unwrap();
    let exe: PathBuf = current_exe().unwrap();
    let status: ExitStatus = Command::new(exe)
        .arg("test_grpc_hook_compressed_subprocess")
        .env("GRPC_COMPRESSED_SUBPROC", "1")
        .status()
        .unwrap();
    assert!(status.success());
}

#[tokio::test]
async fn test_grpc_hook_compressed_subprocess() {
    if var("GRPC_COMPRESSED_SUBPROC").is_err() {
        return;
    }
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let mut client_tcp: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let mut stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    let mut router: GrpcRouter = GrpcRouter::new();
    router.register("/gz/Ok", |p: Vec<u8>| async move { Ok(p) });
    router.register("/gz/Err", |_p: Vec<u8>| async move {
        Err(GrpcError::new(GrpcStatus::Internal, "boom"))
    });
    let _: &GrpcPlugin = GrpcPlugin::init(
        GrpcConfig::default().with_compression(Compress::Gzip),
        router,
    );
    let req_wire: Vec<u8> = GrpcFrame::new(b"compress-me".to_vec())
        .encode(Compress::Unknown)
        .unwrap();
    let mut ok_ctx: Context = Context::default();
    ok_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_method(Method::Post)
        .set_path("/gz/Ok".to_owned())
        .set_body(req_wire.clone())
        .get_mut_headers()
        .insert(
            CONTENT_TYPE.to_owned(),
            VecDeque::from([GRPC_CONTENT_TYPE.to_owned()]),
        );
    let hook_ok: GrpcHook = GrpcHook::new(&mut stream, &mut ok_ctx).await;
    assert_eq!(
        hook_ok.handle(&mut stream, &mut ok_ctx).await,
        Status::Reject
    );
    assert_eq!(
        ok_ctx
            .get_response()
            .try_get_header_back(GRPC_ENCODING_HEADER)
            .as_deref(),
        Some("gzip")
    );
    let mut drain: [u8; 2048] = [0u8; 2048];
    let _: usize = client_tcp.read(&mut drain).await.unwrap();
    let mut err_ctx: Context = Context::default();
    err_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_method(Method::Post)
        .set_path("/gz/Err".to_owned())
        .set_body(req_wire)
        .get_mut_headers()
        .insert(
            CONTENT_TYPE.to_owned(),
            VecDeque::from([GRPC_CONTENT_TYPE.to_owned()]),
        );
    let hook_err: GrpcHook = GrpcHook::new(&mut stream, &mut err_ctx).await;
    assert_eq!(
        hook_err.handle(&mut stream, &mut err_ctx).await,
        Status::Reject
    );
    assert_eq!(
        err_ctx
            .get_response()
            .try_get_header_back(GRPC_ENCODING_HEADER),
        None
    );
    let _: usize = client_tcp.read(&mut drain).await.unwrap();

    let mut h2_get_ctx: Context = Context::default();
    h2_get_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_version(HttpVersion::Http2)
        .set_path("/test.Svc/Echo".to_owned())
        .get_mut_headers()
        .insert(
            CONTENT_TYPE.to_owned(),
            VecDeque::from([GRPC_CONTENT_TYPE.to_owned()]),
        );
    let h2_hook: GrpcHook = GrpcHook::new(&mut stream, &mut h2_get_ctx).await;
    assert_eq!(
        h2_hook.handle(&mut stream, &mut h2_get_ctx).await,
        Status::Reject
    );
    assert_eq!(h2_get_ctx.get_response().get_status_code(), 405);
    let _: usize = client_tcp.read(&mut drain).await.unwrap();
}

#[test]
fn wave9_grpc_simd_tail_and_long_percent_encode() {
    let tail_unsafe: String = GrpcPlugin::percent_encode_grpc_message("0123456789abcdef0123%");
    assert_eq!(tail_unsafe, "0123456789abcdef0123%25");

    let long_prefix: String = "a".repeat(90);
    let long_mid: String = format!("{long_prefix}%mid\nend");
    let encoded_mid: String = GrpcPlugin::percent_encode_grpc_message(&long_mid);
    assert_eq!(encoded_mid, format!("{long_prefix}%25mid%0Aend"));

    let long_end_unsafe: String = format!("{long_prefix}x%");
    let encoded_end: String = GrpcPlugin::percent_encode_grpc_message(&long_end_unsafe);
    assert_eq!(encoded_end, format!("{long_prefix}x%25"));
}

#[test]
fn wave17_grpc_headers_encoding_and_large_len_coverage() {
    let mut digits: [MaybeUninit<u8>; GRPC_LEN_STACK_BUF] =
        [MaybeUninit::uninit(); GRPC_LEN_STACK_BUF];
    assert_eq!(
        format_usize_uninit(5_000_000_000, &mut digits),
        b"5000000000"
    );

    let empty_req: Request = Request::default();
    let empty_hdrs: GrpcRequestHeaders<'_> = extract_grpc_headers(&empty_req);
    assert!(empty_hdrs.content_type.is_none());

    let mut small_req: Request = Request::default();
    small_req
        .get_mut_headers()
        .insert("x-twelve-len".to_owned(), VecDeque::from(["v".to_owned()]));
    small_req
        .get_mut_headers()
        .insert("x-thirteen-13".to_owned(), VecDeque::from(["v".to_owned()]));
    small_req.get_mut_headers().insert(
        GRPC_TIMEOUT_HEADER.to_owned(),
        VecDeque::from(["5S".to_owned()]),
    );
    small_req.get_mut_headers().insert(
        GRPC_ENCODING_HEADER.to_owned(),
        VecDeque::from(["gzip".to_owned()]),
    );
    assert_eq!(request_header_back(&small_req, CONTENT_TYPE), None);
    let small_hdrs: GrpcRequestHeaders<'_> = extract_grpc_headers(&small_req);
    assert_eq!(small_hdrs.grpc_timeout, Some("5S"));
    assert_eq!(small_hdrs.grpc_encoding, Some("gzip"));

    let mut large_req: Request = Request::default();
    for idx in 0..24usize {
        large_req
            .get_mut_headers()
            .insert(format!("x-hdr-{idx}"), VecDeque::from([format!("v-{idx}")]));
    }
    assert_eq!(request_header_back(&large_req, CONTENT_TYPE), None);
    let large_no_ct: GrpcRequestHeaders<'_> = extract_grpc_headers(&large_req);
    assert!(large_no_ct.content_type.is_none());
    large_req.get_mut_headers().insert(
        CONTENT_TYPE.to_owned(),
        VecDeque::from([GRPC_CONTENT_TYPE.to_owned()]),
    );
    large_req.get_mut_headers().insert(
        GRPC_ENCODING_HEADER.to_owned(),
        VecDeque::from(["gzip".to_owned()]),
    );
    large_req.get_mut_headers().insert(
        GRPC_TIMEOUT_HEADER.to_owned(),
        VecDeque::from(["10S".to_owned()]),
    );
    assert_eq!(
        request_header_back(&large_req, CONTENT_TYPE),
        Some(GRPC_CONTENT_TYPE)
    );
    let large_hdrs: GrpcRequestHeaders<'_> = extract_grpc_headers(&large_req);
    assert_eq!(large_hdrs.content_type, Some(GRPC_CONTENT_TYPE));
    assert_eq!(large_hdrs.grpc_encoding, Some("gzip"));
    assert_eq!(large_hdrs.grpc_timeout, Some("10S"));

    assert_eq!(parse_grpc_encoding(Some("zz")), Compress::Unknown);
    assert_eq!(parse_grpc_encoding(Some("lz4x")), Compress::Unknown);
    assert_eq!(parse_grpc_encoding(Some("snappyxx")), Compress::Unknown);
    assert_eq!(parse_grpc_encoding(Some("x-defla")), Compress::Unknown);

    let mut stack: [MaybeUninit<u8>; GRPC_WIRE_STACK_CAP] =
        [const { MaybeUninit::uninit() }; GRPC_WIRE_STACK_CAP];
    assert!(format_http11_grpc_wire_stack("13", b"err", &mut stack).is_some());
    assert!(format_http11_grpc_wire_stack("13", &[0u8; 300], &mut stack).is_none());

    let mut small_r: GrpcRouter = GrpcRouter::new();
    small_r.register("", |p: Vec<u8>| async move { Ok(p) });
    small_r.register("/a.B/foo", |p: Vec<u8>| async move { Ok(p) });
    small_r.register("/a.B/longer-path-x", |p: Vec<u8>| async move { Ok(p) });
    assert!(small_r.has_method(""));
    assert!(!small_r.has_method("/a.B/foz"));
    assert!(!small_r.has_method("/a.B/xoo"));
    assert!(!small_r.has_method("/a.B/xxo"));
    assert!(!small_r.has_method("/a.B/longer-path-o"));
    assert_eq!(
        GrpcPlugin::parse_grpc_timeout(" 100m"),
        Some(Duration::from_millis(100))
    );
    assert_eq!(
        GrpcPlugin::parse_grpc_timeout("100m "),
        Some(Duration::from_millis(100))
    );

    let mut big_r: GrpcRouter = GrpcRouter::new();
    for idx in 0..18usize {
        big_r.register(format!("/svc.S/m{idx}"), |p: Vec<u8>| async move { Ok(p) });
    }
    assert!(big_r.has_method("/svc.S/m17"));
    assert!(!big_r.has_method("/svc.S/absent"));

    let long_consec: String = format!("{}\n\n{}", "a".repeat(260), "b".repeat(10));
    let enc_consec: String = GrpcError::new(GrpcStatus::Internal, long_consec).encoded_message();
    assert!(enc_consec.contains("%0A%0A"));
}

#[tokio::test]
async fn test_grpc_inline_future_heap_branches() {
    let big: [u8; 256] = [5u8; 256];
    let res_big: Result<Vec<u8>, GrpcError> =
        InlineGrpcFuture::new(async move { Ok(vec![big[0]]) }).await;
    assert_eq!(res_big.unwrap(), vec![5u8]);
    let aligned: u128 = 42;
    let res_aligned: Result<Vec<u8>, GrpcError> =
        InlineGrpcFuture::new(async move { Ok(vec![aligned as u8]) }).await;
    assert_eq!(res_aligned.unwrap(), vec![42u8]);
}
