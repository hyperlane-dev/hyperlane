use super::*;

fn put_req_header(req: &mut Request, key: &str, value: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(key.to_owned(), dq);
}

#[test]
fn test_body_limit_global_prefix_and_mime_caps() {
    let config: BodyLimitConfig = BodyLimitConfig::default()
        .with_default_max_bytes(16)
        .with_prefix_limit("/upload", 64)
        .with_prefix_limit("/upload/unlimited", 0)
        .with_mime_limit("application/json", 8);
    let plugin: BodyLimitPlugin = BodyLimitPlugin::new(config);
    assert_eq!(plugin.get_config().get_default_max_bytes(), 16);
    let mut small_req: Request = Request::default();
    small_req
        .set_path("/api/items".to_owned())
        .set_body(vec![b'a'; 12]);
    assert_eq!(
        plugin.evaluate(&small_req),
        BodyLimitDecision::Allow { limit_bytes: 16 }
    );
    let mut big_json: Request = Request::default();
    big_json
        .set_path("/api/items".to_owned())
        .set_body(vec![b'x'; 10]);
    put_req_header(
        &mut big_json,
        CONTENT_TYPE,
        "application/json; charset=utf-8",
    );
    assert_eq!(
        plugin.evaluate(&big_json),
        BodyLimitDecision::Reject {
            limit_bytes: 8,
            observed_bytes: 10,
        }
    );
    let mut upload_req: Request = Request::default();
    upload_req
        .set_path("/upload/avatar".to_owned())
        .set_body(vec![b'z'; 50]);
    assert_eq!(
        plugin.evaluate(&upload_req),
        BodyLimitDecision::Allow { limit_bytes: 64 }
    );
    let mut huge_unlimited: Request = Request::default();
    huge_unlimited
        .set_path("/upload/unlimited/video".to_owned())
        .set_body(vec![b'v'; 200]);
    assert_eq!(
        plugin.evaluate(&huge_unlimited),
        BodyLimitDecision::Allow { limit_bytes: 0 }
    );
    let mut spoofed_cl: Request = Request::default();
    spoofed_cl.set_path("/api/items".to_owned());
    put_req_header(&mut spoofed_cl, CONTENT_LENGTH, "1024");
    assert_eq!(
        plugin.evaluate(&spoofed_cl),
        BodyLimitDecision::Reject {
            limit_bytes: 16,
            observed_bytes: 1024,
        }
    );
    let wire: String = String::from_utf8(plugin.get_prebuilt_reject_wire().to_vec()).unwrap();
    assert!(wire.starts_with("HTTP/1.1 413"));
}

#[test]
fn test_body_limit_helpers_edge_cases_and_config_options() {
    assert_eq!(normalize_prefix(""), "/");
    assert_eq!(normalize_prefix("/"), "/");
    assert_eq!(normalize_prefix("upload/"), "/upload");
    assert_eq!(normalize_prefix("/upload/"), "/upload");
    assert!(path_matches_prefix("/any", "/"));
    assert!(path_matches_prefix("a", "a"));
    assert!(!path_matches_prefix("b", "a"));
    assert!(!path_matches_prefix("/up", "/upload"));
    assert!(!path_matches_prefix("/upload2", "/upload"));
    assert!(path_matches_prefix("/upload/a", "/upload"));
    assert!(!path_matches_prefix("/uploaX", "/upload"));
    assert!(!path_matches_prefix("/xxxxxd", "/upload"));
    assert!(path_matches_prefix("/upload", "/upload"));
    let mut req: Request = Request::default();
    assert_eq!(parse_content_length(&req), None);
    assert_eq!(extract_content_type_media(&req), None);
    put_req_header(&mut req, "x-other", "1");
    assert_eq!(parse_content_length(&req), None);
    assert_eq!(extract_content_type_media(&req), None);
    put_req_header(&mut req, CONTENT_LENGTH, "   ");
    assert_eq!(parse_content_length(&req), None);
    put_req_header(&mut req, CONTENT_LENGTH, "12a");
    assert_eq!(parse_content_length(&req), None);
    put_req_header(
        &mut req,
        CONTENT_LENGTH,
        "999999999999999999999999999999999",
    );
    assert_eq!(parse_content_length(&req), None);
    put_req_header(&mut req, CONTENT_LENGTH, "4");
    assert_eq!(parse_content_length(&req), Some(4));
    put_req_header(&mut req, CONTENT_TYPE, "application/json");
    assert_eq!(extract_content_type_media(&req), Some("application/json"));
    put_req_header(&mut req, CONTENT_TYPE, " ; charset=utf-8");
    assert_eq!(extract_content_type_media(&req), None);
    let mut no_cl_cfg: BodyLimitConfig = BodyLimitConfig::default()
        .with_default_max_bytes(16)
        .with_mime_limit("application/json", 8)
        .with_mime_limit("   ", 4)
        .with_reject_response(HttpStatus::BadRequest, "text/plain", b"too big".to_vec());
    no_cl_cfg.set_check_content_length(false);
    let plugin_no_prefix: BodyLimitPlugin = BodyLimitPlugin::new(no_cl_cfg);
    let mut short_mime_req: Request = Request::default();
    short_mime_req.set_path("/x".to_owned());
    put_req_header(&mut short_mime_req, CONTENT_TYPE, "text");
    assert_eq!(plugin_no_prefix.effective_limit(&short_mime_req), 16);
    put_req_header(
        &mut short_mime_req,
        CONTENT_TYPE,
        "text/plain-long-media-type",
    );
    assert_eq!(plugin_no_prefix.effective_limit(&short_mime_req), 16);
    put_req_header(&mut short_mime_req, CONTENT_LENGTH, "9999");
    assert_eq!(
        plugin_no_prefix.evaluate(&short_mime_req),
        BodyLimitDecision::Allow { limit_bytes: 16 }
    );
    let plain_plugin: BodyLimitPlugin =
        BodyLimitPlugin::new(BodyLimitConfig::default().with_default_max_bytes(16));
    let mut ok_cl_req: Request = Request::default();
    put_req_header(&mut ok_cl_req, CONTENT_LENGTH, "8");
    assert_eq!(
        plain_plugin.evaluate(&ok_cl_req),
        BodyLimitDecision::Allow { limit_bytes: 16 }
    );
}

#[tokio::test]
async fn test_body_limit_hook_uninitialized_and_initialized() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let mut stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_body(vec![b'a'; 32]);
    assert!(BodyLimitPlugin::get().is_none());
    assert_eq!(
        BodyLimitHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let hook_uninit: BodyLimitHook = BodyLimitHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        hook_uninit.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let _: &BodyLimitPlugin = BodyLimitPlugin::init(
        BodyLimitConfig::default()
            .with_default_max_bytes(10)
            .with_prefix_limit("/big", 64),
    );
    let mut big_allow_ctx: Context = Context::default();
    big_allow_ctx.get_mut_request().set_path("/big".to_owned());
    big_allow_ctx.get_mut_request().set_body(vec![b'a'; 20]);
    assert_eq!(
        BodyLimitHook::try_handle_sync(&mut stream, &mut big_allow_ctx),
        Some(Status::Continue)
    );
    let mut small_ctx: Context = Context::default();
    small_ctx.get_mut_request().set_body(vec![b'a'; 4]);
    assert_eq!(
        BodyLimitHook::try_handle_sync(&mut stream, &mut small_ctx),
        Some(Status::Continue)
    );
    let hook_allow: BodyLimitHook = BodyLimitHook::new(&mut stream, &mut small_ctx).await;
    assert_eq!(
        hook_allow.handle(&mut stream, &mut small_ctx).await,
        Status::Continue
    );
    assert_eq!(BodyLimitHook::try_handle_sync(&mut stream, &mut ctx), None);
    let hook_stashed: BodyLimitHook = BodyLimitHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        hook_stashed.handle(&mut stream, &mut ctx).await,
        Status::Reject
    );
    ctx.set_attribute("unrelated", "1".to_owned());
    let hook_direct_reject: BodyLimitHook = BodyLimitHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        hook_direct_reject.handle(&mut stream, &mut ctx).await,
        Status::Reject
    );
    drop(stream);
    drop(client);
    drop(listener);
}

#[test]
fn test_body_limit_wave10_fast_paths_and_slot_reuse() {
    let mut ctx: Context = Context::default();
    ctx.set_attribute("other", "1".to_owned());
    stash_body_limit_reject(&mut ctx);
    stash_body_limit_reject(&mut ctx);
    assert!(
        ctx.get_mut_attributes()
            .remove(ATTR_BODY_LIMIT_REJECT_MAP_KEY)
            .is_some()
    );

    let mut req_long: Request = Request::default();
    let _: Option<VecDeque<String>> = req_long.get_mut_headers().insert(
        CONTENT_LENGTH.to_owned(),
        VecDeque::from(["1000000000000000000".to_owned()]),
    );
    assert_eq!(
        parse_content_length(&req_long),
        Some(1_000_000_000_000_000_000)
    );

    let mut req_long_bad: Request = Request::default();
    let _: Option<VecDeque<String>> = req_long_bad.get_mut_headers().insert(
        CONTENT_LENGTH.to_owned(),
        VecDeque::from(["100000000000000000a".to_owned()]),
    );
    assert_eq!(parse_content_length(&req_long_bad), None);

    let mut req_three: Request = Request::default();
    let _: Option<VecDeque<String>> = req_three
        .get_mut_headers()
        .insert("a".to_owned(), VecDeque::from(["1".to_owned()]));
    let _: Option<VecDeque<String>> = req_three
        .get_mut_headers()
        .insert("b".to_owned(), VecDeque::from(["2".to_owned()]));
    let _: Option<VecDeque<String>> = req_three
        .get_mut_headers()
        .insert(CONTENT_LENGTH.to_owned(), VecDeque::from(["42".to_owned()]));
    assert_eq!(parse_content_length(&req_three), Some(42));

    let mime_only: BodyLimitPlugin = BodyLimitPlugin::new(
        BodyLimitConfig::default()
            .with_mime_limit("text/plain", 64)
            .with_mime_limit("application/json", 128),
    );
    let mut req_mime: Request = Request::default();
    let _: Option<VecDeque<String>> = req_mime.get_mut_headers().insert(
        CONTENT_TYPE.to_owned(),
        VecDeque::from(["text/plain".to_owned()]),
    );
    assert_eq!(mime_only.effective_limit(&req_mime), 64);

    let prefix_only: BodyLimitPlugin = BodyLimitPlugin::new(
        BodyLimitConfig::default()
            .with_prefix_limit("/upload", 256)
            .with_prefix_limit("/upload/large", 512),
    );
    let mut req_nomatch: Request = Request::default();
    req_nomatch.set_path("/other".to_owned());
    assert_eq!(
        prefix_only.effective_limit(&req_nomatch),
        DEFAULT_MAX_BODY_BYTES
    );

    let mut large_ctx: Context = Context::default();
    for idx in 0..20usize {
        large_ctx.set_attribute(format!("k{idx}"), "v".to_owned());
    }
    stash_body_limit_reject(&mut large_ctx);
    stash_body_limit_reject(&mut large_ctx);
    assert!(
        large_ctx
            .get_mut_attributes()
            .remove(ATTR_BODY_LIMIT_REJECT_MAP_KEY)
            .is_some()
    );

    let root_and_dirty: BodyLimitPlugin = BodyLimitPlugin::new(
        BodyLimitConfig::default()
            .with_prefix_limit("/", 99)
            .with_mime_limit("text/plain; charset=utf-8", 32),
    );
    let mut req_root: Request = Request::default();
    req_root.set_path("/anything".to_owned());
    assert_eq!(root_and_dirty.effective_limit(&req_root), 99);
    assert_eq!(root_and_dirty.match_mime_limit("   "), None);
    assert_eq!(
        root_and_dirty.match_mime_limit("text/plain; charset=utf-8"),
        None
    );

    let clean_mime_only: BodyLimitPlugin = BodyLimitPlugin::new(
        BodyLimitConfig::default()
            .with_prefix_limit("/upload", 256)
            .with_mime_limit("application/json", 128),
    );
    let mut req_short: Request = Request::default();
    req_short.set_path("/".to_owned());
    assert_eq!(
        clean_mime_only.effective_limit(&req_short),
        DEFAULT_MAX_BODY_BYTES
    );
    assert_eq!(clean_mime_only.match_prefix_limit("/user"), None);
    assert_eq!(clean_mime_only.match_prefix_limit("/upload_other"), None);
    assert_eq!(clean_mime_only.match_mime_limit("a"), None);
    assert_eq!(clean_mime_only.match_mime_limit("video/mp4"), None);
    assert_eq!(clean_mime_only.match_mime_limit("application/xml"), None);

    let two_mime: BodyLimitPlugin = BodyLimitPlugin::new(
        BodyLimitConfig::default()
            .with_mime_limit("application/json", 128)
            .with_mime_limit("text/plain", 64),
    );
    assert_eq!(two_mime.match_mime_limit("text/html"), None);
    assert_eq!(two_mime.match_mime_limit("text/html_extra"), None);

    let mut bad_cl_req: Request = Request::default();
    let _: Option<VecDeque<String>> = bad_cl_req.get_mut_headers().insert(
        CONTENT_LENGTH.to_owned(),
        VecDeque::from(["not-a-number".to_owned()]),
    );
    assert!(matches!(
        two_mime.evaluate(&bad_cl_req),
        BodyLimitDecision::Allow { .. }
    ));

    let mut no_cl_cfg: BodyLimitConfig = BodyLimitConfig::default().with_default_max_bytes(10);
    no_cl_cfg.set_check_content_length(false);
    let no_cl_plugin: BodyLimitPlugin = BodyLimitPlugin::new(no_cl_cfg);
    let mut req_no_cl: Request = Request::default();
    let _: Option<VecDeque<String>> = req_no_cl.get_mut_headers().insert(
        CONTENT_LENGTH.to_owned(),
        VecDeque::from(["999".to_owned()]),
    );
    assert!(matches!(
        no_cl_plugin.evaluate(&req_no_cl),
        BodyLimitDecision::Allow { limit_bytes: 10 }
    ));
}

#[test]
fn test_body_limit_wave20_full_coverage() {
    assert_eq!(trim_ascii_fast(b""), b"");
    assert_eq!(trim_ascii_fast(b" abc "), b"abc");
    assert_eq!(trim_ascii_fast(b"abc "), b"abc");
    assert_eq!(trim_ascii_fast(b"abc"), b"abc");
    assert_eq!(find_semi_simd(b"0123456789abcde;tail"), Some(15));
    assert_eq!(find_semi_simd(b"0123456789abcdef01;tail"), Some(18));
    assert_eq!(find_semi_simd(b"0123456789abcdef0123456789abcdef"), None);
    assert_eq!(find_semi_simd(b"short;x"), Some(5));
    assert_eq!(find_semi_simd(b"short"), None);
    let mut big_hdrs: RequestHeaders = RequestHeaders::default();
    let _: Option<VecDeque<String>> = big_hdrs.insert(
        CONTENT_TYPE.to_owned(),
        VecDeque::from(["application/json; charset=utf-8".to_owned()]),
    );
    let _: Option<VecDeque<String>> = big_hdrs.insert(
        CONTENT_LENGTH.to_owned(),
        VecDeque::from(["100".to_owned()]),
    );
    let _: Option<VecDeque<String>> =
        big_hdrs.insert("x-extra".to_owned(), VecDeque::from(["1".to_owned()]));
    assert_eq!(
        scan_ct_and_cl(&big_hdrs, true),
        (Some("application/json; charset=utf-8"), Some("100"))
    );
    assert_eq!(
        scan_ct_and_cl(&big_hdrs, false),
        (Some("application/json; charset=utf-8"), None)
    );
    let mut small_hdrs: RequestHeaders = RequestHeaders::default();
    let _: Option<VecDeque<String>> =
        small_hdrs.insert("x-other".to_owned(), VecDeque::from(["1".to_owned()]));
    assert_eq!(scan_ct_and_cl(&small_hdrs, false), (None, None));
    assert_eq!(scan_ct_and_cl(&small_hdrs, true), (None, None));
    assert_eq!(
        scan_ct_and_cl(&RequestHeaders::default(), true),
        (None, None)
    );
    let mime_no_cl_plugin: BodyLimitPlugin = BodyLimitPlugin::new({
        let mut cfg: BodyLimitConfig = BodyLimitConfig::default()
            .with_default_max_bytes(1024)
            .with_mime_limit("application/json", 64);
        cfg.set_check_content_length(false);
        cfg
    });
    let mut req_mime_nocl: Request = Request::default();
    let _: Option<VecDeque<String>> = req_mime_nocl.get_mut_headers().insert(
        CONTENT_TYPE.to_owned(),
        VecDeque::from(["application/json".to_owned()]),
    );
    assert!(matches!(
        mime_no_cl_plugin.evaluate(&req_mime_nocl),
        BodyLimitDecision::Allow { limit_bytes: 64 }
    ));
    let pref_only: BodyLimitPlugin = BodyLimitPlugin::new(
        BodyLimitConfig::default()
            .with_default_max_bytes(1024)
            .with_prefix_limit("/upload", 4096),
    );
    let mut req_non_pref: Request = Request::default();
    req_non_pref.set_path("/other".to_owned());
    assert_eq!(pref_only.effective_limit(&req_non_pref), 1024);
    let plain_plugin: BodyLimitPlugin = BodyLimitPlugin::new(BodyLimitConfig::default());
    assert_eq!(
        plain_plugin.effective_limit(&req_non_pref),
        DEFAULT_MAX_BODY_BYTES
    );
    let mut req_pref: Request = Request::default();
    req_pref.set_path("/upload/a".to_owned());
    assert_eq!(pref_only.effective_limit(&req_pref), 4096);
    assert!(matches!(
        pref_only.evaluate(&req_non_pref),
        BodyLimitDecision::Allow { limit_bytes: 1024 }
    ));
    let mut large_ctx: Context = Context::default();
    for idx in 0usize..24usize {
        large_ctx.set_attribute(format!("k{idx}"), idx);
    }
    assert!(!take_body_limit_reject(&large_ctx));
    stash_body_limit_reject(&mut large_ctx);
    stash_body_limit_reject(&mut large_ctx);
    assert!(take_body_limit_reject(&large_ctx));
    assert!(!take_body_limit_reject(&large_ctx));
    let mut small_ctx: Context = Context::default();
    small_ctx.set_attribute("other", 1u8);
    assert!(!take_body_limit_reject(&small_ctx));
    let _: Option<ArcAnySendSync> = small_ctx
        .get_mut_attributes()
        .insert(ATTR_BODY_LIMIT_REJECT_MAP_KEY.to_owned(), Arc::new(1u8));
    assert!(!take_body_limit_reject(&small_ctx));
    stash_body_limit_reject(&mut small_ctx);
    assert!(take_body_limit_reject(&small_ctx));
}

#[test]
fn test_body_limit_r88_min_nonzero_and_fast_admission() {
    let unlimited_plugin: BodyLimitPlugin = BodyLimitPlugin::new(
        BodyLimitConfig::default()
            .with_default_max_bytes(0)
            .with_prefix_limit("/free", 0)
            .with_mime_limit("text/plain", 0),
    );
    let mut req_unlim: Request = Request::default();
    req_unlim.set_body(vec![b'x'; 2048]);
    assert!(unlimited_plugin.is_definitely_allowed(&req_unlim));
    let mixed_plugin: BodyLimitPlugin = BodyLimitPlugin::new(
        BodyLimitConfig::default()
            .with_default_max_bytes(1024)
            .with_prefix_limit("/upload", 4096)
            .with_prefix_limit("/free", 0)
            .with_mime_limit("text/plain", 512)
            .with_mime_limit("application/octet-stream", 0),
    );
    let mut req_small: Request = Request::default();
    req_small.set_body(vec![b'a'; 128]);
    assert!(mixed_plugin.is_definitely_allowed(&req_small));
    let mut req_cl_ok: Request = Request::default();
    req_cl_ok.get_mut_headers().insert(
        CONTENT_LENGTH.to_owned(),
        VecDeque::from(["256".to_owned()]),
    );
    assert!(mixed_plugin.is_definitely_allowed(&req_cl_ok));
    let mut req_cl_bad: Request = Request::default();
    req_cl_bad.get_mut_headers().insert(
        CONTENT_LENGTH.to_owned(),
        VecDeque::from(["abc".to_owned()]),
    );
    assert!(mixed_plugin.is_definitely_allowed(&req_cl_bad));
    let mut req_cl_big: Request = Request::default();
    req_cl_big.get_mut_headers().insert(
        CONTENT_LENGTH.to_owned(),
        VecDeque::from(["1000".to_owned()]),
    );
    assert!(!mixed_plugin.is_definitely_allowed(&req_cl_big));
    let mut req_body_big: Request = Request::default();
    req_body_big.set_body(vec![b'b'; 600]);
    assert!(!mixed_plugin.is_definitely_allowed(&req_body_big));
    let mut no_cl_cfg: BodyLimitConfig = BodyLimitConfig::default().with_default_max_bytes(512);
    no_cl_cfg.set_check_content_length(false);
    let no_cl_plugin: BodyLimitPlugin = BodyLimitPlugin::new(no_cl_cfg);
    assert!(no_cl_plugin.is_definitely_allowed(&req_cl_big));
}
