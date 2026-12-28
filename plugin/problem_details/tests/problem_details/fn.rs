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

#[test]
fn test_problem_details_templates_titles_escaping_and_decimals() {
    let standard_statuses: [usize; 14] = [
        400, 401, 403, 404, 405, 409, 413, 422, 429, 500, 502, 503, 504, 418,
    ];
    for status in standard_statuses {
        let title: &str = ProblemDetails::default_title_for_status(status);
        let pd: ProblemDetails = ProblemDetails::new(status, title);
        let bytes: Vec<u8> = pd.to_json_bytes();
        let parsed: ProblemDetails = from_slice(&bytes).unwrap();
        assert_eq!(parsed.get_status(), status);
        assert_eq!(parsed.get_title(), title);
        assert_eq!(parsed.get_problem_type(), ABOUT_BLANK_TYPE);
    }
    let pd_zero: ProblemDetails = ProblemDetails::new(0, "Zero");
    let parsed_zero: ProblemDetails = from_slice(&pd_zero.to_json_bytes()).unwrap();
    assert_eq!(parsed_zero.get_status(), 0);
    let pd_large: ProblemDetails = ProblemDetails::new(1234, "Custom Large");
    let parsed_large: ProblemDetails = from_slice(&pd_large.to_json_bytes()).unwrap();
    assert_eq!(parsed_large.get_status(), 1234);
    let custom_title_400: ProblemDetails = ProblemDetails::new(400, "Custom 400 Title");
    let parsed_400: ProblemDetails = from_slice(&custom_title_400.to_json_bytes()).unwrap();
    assert_eq!(parsed_400.get_title(), "Custom 400 Title");
    let escaped: ProblemDetails = ProblemDetails::new(400, "\"quote\"\\slash")
        .with_type("https://example.com/probs/escaped")
        .with_detail("\x08\x0c\n\r\t\x01mid\x1f")
        .with_instance("/items/1\"");
    let escaped_bytes: Vec<u8> = escaped.to_json_bytes();
    let parsed_escaped: ProblemDetails = from_slice(&escaped_bytes).unwrap();
    assert_eq!(parsed_escaped.get_title(), "\"quote\"\\slash");
    assert_eq!(
        parsed_escaped.get_problem_type(),
        "https://example.com/probs/escaped"
    );
    assert_eq!(
        parsed_escaped.try_get_detail().as_deref(),
        Some("\x08\x0c\n\r\t\x01mid\x1f")
    );
    assert_eq!(
        parsed_escaped.try_get_instance().as_deref(),
        Some("/items/1\"")
    );
    let empty_title: ProblemDetails = ProblemDetails::new(400, "");
    let parsed_empty: ProblemDetails = from_slice(&empty_title.to_json_bytes()).unwrap();
    assert_eq!(parsed_empty.get_title(), "");
    let with_inst_only: ProblemDetails =
        ProblemDetails::new(404, ProblemDetails::default_title_for_status(404))
            .with_instance("/explicit/instance");
    let mut inst_ctx: Context = Context::default();
    with_inst_only.apply(&mut inst_ctx);
    let parsed_inst: ProblemDetails = from_slice(inst_ctx.get_response().get_body()).unwrap();
    assert_eq!(
        parsed_inst.try_get_instance().as_deref(),
        Some("/explicit/instance")
    );
    let mut resp: Response = Response::default();
    with_inst_only.write_to_response(&mut resp);
    assert_eq!(resp.get_status_code(), 404);
    let with_ext_only: Vec<u8> = ProblemDetails::from_status(HttpStatus::BadRequest)
        .with_extension("code", json!("E001"))
        .to_json_bytes();
    assert!(
        String::from_utf8(with_ext_only)
            .unwrap()
            .contains("\"E001\"")
    );
    let long_path: String = format!("/{}", "a".repeat(300));
    let mut long_ctx: Context = Context::default();
    long_ctx.get_mut_request().set_path(long_path.clone());
    ProblemDetails::from_status(HttpStatus::BadRequest)
        .with_extension("code", json!("E001"))
        .apply(&mut long_ctx);
    let parsed_long: ProblemDetails = from_slice(long_ctx.get_response().get_body()).unwrap();
    assert_eq!(
        parsed_long.try_get_instance().as_deref(),
        Some(long_path.as_str())
    );
}

#[test]
fn test_problem_details_normalization_and_builder() {
    let mut disabled_cfg: ProblemDetailsConfig = ProblemDetailsConfig::default();
    disabled_cfg.set_auto_normalize(false);
    let disabled_plugin: ProblemDetailsPlugin = ProblemDetailsPlugin::new(disabled_cfg);
    let mut disabled_ctx: Context = Context::default();
    disabled_ctx.get_mut_response().set_status_code(404);
    assert!(!disabled_plugin.normalize_context(&mut disabled_ctx));
    let plugin: ProblemDetailsPlugin = ProblemDetailsPlugin::new(
        ProblemDetailsConfig::default().with_type_base_uri("https://api.example.com/errors/"),
    );
    let mut ok_ctx: Context = Context::default();
    ok_ctx
        .get_mut_response()
        .set_status_code(200)
        .set_body("ok");
    assert!(!plugin.normalize_context(&mut ok_ctx));
    let mut no_hdr_ctx: Context = Context::default();
    no_hdr_ctx
        .get_mut_request()
        .set_path("/no-headers".to_owned());
    no_hdr_ctx.get_mut_response().set_status_code(404);
    assert!(plugin.normalize_context(&mut no_hdr_ctx));
    let mut other_hdr_ctx: Context = Context::default();
    other_hdr_ctx
        .get_mut_request()
        .set_path("/other-hdr".to_owned());
    other_hdr_ctx
        .get_mut_response()
        .set_status_code(404)
        .set_header("x-custom", "1");
    assert!(plugin.normalize_context(&mut other_hdr_ctx));
    let mut already_pd_ctx: Context = Context::default();
    already_pd_ctx
        .get_mut_response()
        .set_status_code(400)
        .set_header(CONTENT_TYPE, PROBLEM_JSON_MEDIA_TYPE)
        .set_body("{}");
    assert!(!plugin.normalize_context(&mut already_pd_ctx));
    let mut json_body_ctx: Context = Context::default();
    json_body_ctx
        .get_mut_response()
        .set_status_code(400)
        .set_header(CONTENT_TYPE, "application/json; charset=utf-8")
        .set_body("{\"error\":true}");
    assert!(!plugin.normalize_context(&mut json_body_ctx));
    let mut short_ct_body_ctx: Context = Context::default();
    short_ct_body_ctx
        .get_mut_response()
        .set_status_code(400)
        .set_header(CONTENT_TYPE, "text/xml")
        .set_body("<err/>");
    assert!(!plugin.normalize_context(&mut short_ct_body_ctx));
    let mut json_empty_ctx: Context = Context::default();
    json_empty_ctx
        .get_mut_request()
        .set_path("/empty-json".to_owned());
    json_empty_ctx
        .get_mut_response()
        .set_status_code(404)
        .set_header(CONTENT_TYPE, "application/json");
    assert!(plugin.normalize_context(&mut json_empty_ctx));
    let mut err_ctx: Context = Context::default();
    err_ctx.get_mut_request().set_path("/orders/99".to_owned());
    err_ctx
        .get_mut_response()
        .set_status_code(404)
        .set_header(CONTENT_TYPE, "text/plain")
        .set_body("order not found");
    assert!(plugin.normalize_context(&mut err_ctx));
    let parsed: ProblemDetails = from_slice(err_ctx.get_response().get_body()).unwrap();
    assert_eq!(parsed.get_status(), 404);
    assert_eq!(parsed.get_title(), "Not Found");
    assert_eq!(
        parsed.get_problem_type(),
        "https://api.example.com/errors/404"
    );
    assert_eq!(parsed.try_get_detail().as_deref(), Some("order not found"));
    assert_eq!(parsed.try_get_instance().as_deref(), Some("/orders/99"));
    let mut ws_body_ctx: Context = Context::default();
    ws_body_ctx.get_mut_request().set_path("/ws".to_owned());
    ws_body_ctx
        .get_mut_response()
        .set_status_code(400)
        .set_header(CONTENT_TYPE, "text/plain")
        .set_body("   \t\n ");
    assert!(plugin.normalize_context(&mut ws_body_ctx));
    let parsed_ws: ProblemDetails = from_slice(ws_body_ctx.get_response().get_body()).unwrap();
    assert!(parsed_ws.try_get_detail().is_none());
    let mut invalid_utf8_ctx: Context = Context::default();
    invalid_utf8_ctx
        .get_mut_request()
        .set_path("/bin".to_owned());
    invalid_utf8_ctx
        .get_mut_response()
        .set_status_code(400)
        .set_header(CONTENT_TYPE, "text/plain")
        .set_body(vec![0xFFu8, 0xFEu8]);
    assert!(plugin.normalize_context(&mut invalid_utf8_ctx));
    let parsed_bin: ProblemDetails =
        from_slice(invalid_utf8_ctx.get_response().get_body()).unwrap();
    assert!(parsed_bin.try_get_detail().is_none());
    let long_detail: String = "d".repeat(300);
    let long_path: String = format!("/{}", "p".repeat(300));
    let mut long_norm_ctx: Context = Context::default();
    long_norm_ctx.get_mut_request().set_path(long_path.clone());
    long_norm_ctx
        .get_mut_response()
        .set_status_code(400)
        .set_header(CONTENT_TYPE, "text/plain")
        .set_body(long_detail.clone());
    assert!(plugin.normalize_context(&mut long_norm_ctx));
    let parsed_long: ProblemDetails = from_slice(long_norm_ctx.get_response().get_body()).unwrap();
    assert_eq!(
        parsed_long.try_get_detail().as_deref(),
        Some(long_detail.as_str())
    );
    assert_eq!(
        parsed_long.try_get_instance().as_deref(),
        Some(long_path.as_str())
    );
    let mut s500_ctx: Context = Context::default();
    s500_ctx.get_mut_request().set_path("/pay".to_owned());
    s500_ctx
        .get_mut_response()
        .set_status_code(500)
        .set_header(CONTENT_TYPE, "text/plain")
        .set_body("postgres password leak");
    assert!(plugin.normalize_context(&mut s500_ctx));
    let parsed500: ProblemDetails = from_slice(s500_ctx.get_response().get_body()).unwrap();
    assert!(parsed500.try_get_detail().is_none());
    let mut unmasked_cfg: ProblemDetailsConfig =
        ProblemDetailsConfig::default().with_mask_server_error_details(false);
    unmasked_cfg.set_include_instance(false);
    let unmasked_plugin: ProblemDetailsPlugin = ProblemDetailsPlugin::new(unmasked_cfg);
    let mut s500_open_ctx: Context = Context::default();
    s500_open_ctx.get_mut_request().set_path("/pay".to_owned());
    s500_open_ctx
        .get_mut_response()
        .set_status_code(500)
        .set_header(CONTENT_TYPE, "text/plain")
        .set_body("exposed detail");
    assert!(unmasked_plugin.normalize_context(&mut s500_open_ctx));
    let parsed_open: ProblemDetails = from_slice(s500_open_ctx.get_response().get_body()).unwrap();
    assert_eq!(
        parsed_open.try_get_detail().as_deref(),
        Some("exposed detail")
    );
    assert!(parsed_open.try_get_instance().is_none());
    let custom: ProblemDetails = ProblemDetails::from_status(HttpStatus::UnprocessableEntity)
        .with_detail("validation failed")
        .with_extension("field", json!("email"));
    let mut custom_ctx: Context = Context::default();
    custom_ctx.get_mut_request().set_path("/signup".to_owned());
    custom.apply(&mut custom_ctx);
    assert_eq!(custom_ctx.get_response().get_status_code(), 422);
}

#[tokio::test]
async fn test_problem_details_global_singleton_and_hook() {
    let (mut stream, _client): (Stream, TcpStream) = make_test_stream().await;
    let mut ctx: Context = Context::default();
    ctx.get_mut_response().set_status_code(404);
    assert!(ProblemDetailsPlugin::get().is_none());
    assert_eq!(
        ProblemDetailsHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let uninit_hook: ProblemDetailsHook = ProblemDetailsHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        uninit_hook.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let _: &'static ProblemDetailsPlugin =
        ProblemDetailsPlugin::init(ProblemDetailsConfig::default());
    assert!(ProblemDetailsPlugin::get().is_some());
    assert_eq!(
        ProblemDetailsHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    assert!(!ctx.get_response().get_body().is_empty());
    let mut ctx2: Context = Context::default();
    ctx2.get_mut_response().set_status_code(503);
    let init_hook: ProblemDetailsHook = ProblemDetailsHook::new(&mut stream, &mut ctx2).await;
    assert_eq!(
        init_hook.handle(&mut stream, &mut ctx2).await,
        Status::Continue
    );
    let parsed: ProblemDetails = from_slice(ctx2.get_response().get_body()).unwrap();
    assert_eq!(parsed.get_status(), 503);
    let mut num_out: Vec<u8> = Vec::new();
    write_usize_decimal(0, &mut num_out);
    write_usize_decimal(42, &mut num_out);
    write_usize_decimal(404, &mut num_out);
    write_usize_decimal(12345, &mut num_out);
    assert_eq!(num_out.as_slice(), b"04240412345");
    assert_eq!(
        find_json_escape_offset(b"0123456789abcdef0123456789abcdef\"tail"),
        32usize
    );
    assert_eq!(find_json_escape_offset(b"0123456789abcdef\\tail"), 16usize);
    assert_eq!(
        find_json_escape_offset(b"0123456789abcdef\x01tail"),
        16usize
    );
    assert_eq!(
        find_json_escape_offset(b"0123456789abcdef0123456789abcdef"),
        32usize
    );
    let mut esc_out: Vec<u8> = Vec::new();
    write_json_escaped_inner(b"\"0123456789abcdef\\0123456789abcdef\x01", &mut esc_out);
    assert_eq!(
        esc_out.as_slice(),
        b"\\\"0123456789abcdef\\\\0123456789abcdef\\u0001"
    );

    let mut big_hdrs: ResponseHeaders = ResponseHeaders::default();
    big_hdrs.reserve(32);
    for i in 0..20usize {
        let mut q: VecDeque<String> = VecDeque::new();
        q.push_back("v".to_owned());
        big_hdrs.insert(format!("x-p-{i}"), q);
    }
    assert_eq!(find_content_type_back(&big_hdrs), None);
    set_content_type_problem_json(&mut big_hdrs);
    assert_eq!(
        find_content_type_back(&big_hdrs),
        Some(PROBLEM_JSON_MEDIA_TYPE)
    );
    set_content_type_problem_json(&mut big_hdrs);
    big_hdrs.get_mut(CONTENT_TYPE).unwrap().clear();
    set_content_type_problem_json(&mut big_hdrs);
    assert_eq!(
        find_content_type_back(&big_hdrs),
        Some(PROBLEM_JSON_MEDIA_TYPE)
    );
    let mut small_hdrs: ResponseHeaders = ResponseHeaders::default();
    small_hdrs.insert("x-other-type".to_owned(), VecDeque::from(["v".to_owned()]));
    assert_eq!(find_content_type_back(&small_hdrs), None);
    let escaped_pd: ProblemDetails =
        ProblemDetails::from_status(HttpStatus::NotFound).with_instance("/api/\"quoted\"");
    let escaped_json: String = String::from_utf8(escaped_pd.to_json_bytes()).unwrap();
    assert!(escaped_json.contains("\\\"quoted\\\""));
    let plugin: ProblemDetailsPlugin = ProblemDetailsPlugin::new(ProblemDetailsConfig::default());
    let mut utf8_ctx: Context = Context::default();
    utf8_ctx
        .get_mut_request()
        .set_path("/caf\u{00e9}".to_owned());
    utf8_ctx
        .get_mut_response()
        .set_status_code(400)
        .set_header(CONTENT_TYPE, "text/plain")
        .set_body("  caf\u{00e9}  ".as_bytes());
    assert!(plugin.normalize_context(&mut utf8_ctx));
    assert!(String::from_utf8_lossy(utf8_ctx.get_response().get_body()).contains("caf\u{00e9}"));
}
