use super::*;

#[test]
fn test_cors_exact_suffix_custom_and_credentials_safety() {
    let exact: CompiledCors = CompiledCors::compile(
        CorsConfig::strict(["https://app.example.com"])
            .with_allow_credentials(true)
            .with_expose_headers(["x-request-id"]),
    );
    assert_eq!(
        exact.resolve_origin("https://APP.example.com"),
        Some("https://APP.example.com")
    );
    assert_eq!(exact.resolve_origin("https://evil.example.com"), None);
    let any_creds: CompiledCors =
        CompiledCors::compile(CorsConfig::permissive().with_allow_credentials(true));
    assert_eq!(
        any_creds.resolve_origin("https://tenant.io"),
        Some("https://tenant.io")
    );
    let suffix: CompiledCors = CompiledCors::compile(
        CorsConfig::default().with_allow_origin(AllowOrigin::suffix([".svc.local"])),
    );
    assert_eq!(
        suffix.resolve_origin("https://api.svc.local:8443"),
        Some("https://api.svc.local:8443")
    );
    assert_eq!(suffix.resolve_origin("https://evilsvc.local"), None);
    let custom: CompiledCors = CompiledCors::compile(CorsConfig::default().with_allow_origin(
        AllowOrigin::custom(|origin: &str| origin.starts_with("https://ok.")),
    ));
    assert_eq!(
        custom.resolve_origin("https://ok.domain"),
        Some("https://ok.domain")
    );
    assert_eq!(custom.resolve_origin("http://ok.domain"), None);
}

#[test]
fn test_cors_preflight_and_normal_request_headers() {
    let policy: CompiledCors = CompiledCors::compile(
        CorsConfig::strict(["https://web.example.com"])
            .with_allow_credentials(true)
            .with_allow_headers(["*"])
            .with_expose_headers(["x-trace-id"])
            .with_allow_private_network(true),
    );
    let mut preflight_ctx: Context = Context::default();
    preflight_ctx
        .get_mut_request()
        .set_method(Method::Options)
        .get_mut_headers()
        .insert(
            ORIGIN.to_owned(),
            VecDeque::from(["https://web.example.com".to_owned()]),
        );
    preflight_ctx.get_mut_request().get_mut_headers().insert(
        ACCESS_CONTROL_REQUEST_METHOD.to_owned(),
        VecDeque::from(["POST".to_owned()]),
    );
    preflight_ctx.get_mut_request().get_mut_headers().insert(
        ACCESS_CONTROL_REQUEST_HEADERS.to_owned(),
        VecDeque::from(["authorization, x-custom".to_owned()]),
    );
    preflight_ctx.get_mut_request().get_mut_headers().insert(
        ACCESS_CONTROL_REQUEST_PRIVATE_NETWORK.to_owned(),
        VecDeque::from(["true".to_owned()]),
    );
    assert!(policy.apply_request(&mut preflight_ctx));
    assert_eq!(
        preflight_ctx.get_response().get_status_code(),
        HttpStatus::NoContent.code()
    );
    assert_eq!(
        preflight_ctx
            .get_response()
            .try_get_header_back(ACCESS_CONTROL_ALLOW_ORIGIN)
            .as_deref(),
        Some("https://web.example.com")
    );
    assert_eq!(
        preflight_ctx
            .get_response()
            .try_get_header_back(ACCESS_CONTROL_ALLOW_CREDENTIALS)
            .as_deref(),
        Some("true")
    );
    assert_eq!(
        preflight_ctx
            .get_response()
            .try_get_header_back(ACCESS_CONTROL_ALLOW_HEADERS)
            .as_deref(),
        Some("authorization, x-custom")
    );
    assert!(
        preflight_ctx
            .get_response()
            .try_get_header_back(ACCESS_CONTROL_ALLOW_METHODS)
            .is_some()
    );
    assert_eq!(
        preflight_ctx
            .get_response()
            .try_get_header_back(ACCESS_CONTROL_MAX_AGE)
            .as_deref(),
        Some("600")
    );
    assert_eq!(
        preflight_ctx
            .get_response()
            .try_get_header_back(ACCESS_CONTROL_ALLOW_PRIVATE_NETWORK)
            .as_deref(),
        Some("true")
    );
    let mut normal_ctx: Context = Context::default();
    normal_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .get_mut_headers()
        .insert(
            ORIGIN.to_owned(),
            VecDeque::from(["https://web.example.com".to_owned()]),
        );
    assert!(!policy.apply_request(&mut normal_ctx));
    assert_eq!(
        normal_ctx
            .get_response()
            .try_get_header_back(ACCESS_CONTROL_EXPOSE_HEADERS)
            .as_deref(),
        Some("x-trace-id")
    );
    assert_eq!(
        normal_ctx
            .get_response()
            .try_get_header_back(VARY)
            .as_deref(),
        Some("Origin")
    );
    normal_ctx.get_mut_response().clear_headers();
    policy.ensure_response_headers(&mut normal_ctx);
    assert_eq!(
        normal_ctx
            .get_response()
            .try_get_header_back(ACCESS_CONTROL_ALLOW_ORIGIN)
            .as_deref(),
        Some("https://web.example.com")
    );
}

#[test]
fn test_cors_invalid_allow_headers_does_not_reflect_client_headers() {
    let policy: CompiledCors = CompiledCors::compile(
        CorsConfig::strict(["https://web.example.com"]).with_allow_headers(["X-Bad\r\nInjected"]),
    );
    assert!(!policy.mirror_headers);
    let mut preflight_ctx: Context = Context::default();
    preflight_ctx
        .get_mut_request()
        .set_method(Method::Options)
        .get_mut_headers()
        .insert(
            ORIGIN.to_owned(),
            VecDeque::from(["https://web.example.com".to_owned()]),
        );
    preflight_ctx.get_mut_request().get_mut_headers().insert(
        ACCESS_CONTROL_REQUEST_METHOD.to_owned(),
        VecDeque::from(["POST".to_owned()]),
    );
    preflight_ctx.get_mut_request().get_mut_headers().insert(
        ACCESS_CONTROL_REQUEST_HEADERS.to_owned(),
        VecDeque::from(["x-arbitrary-client".to_owned()]),
    );
    assert!(policy.apply_request(&mut preflight_ctx));
    assert_eq!(
        preflight_ctx
            .get_response()
            .try_get_header_back(ACCESS_CONTROL_ALLOW_HEADERS),
        None
    );
}

#[tokio::test]
async fn test_cors_sync_fast_path_for_non_preflight_options_and_wildcard() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let mut stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    let mut uninit_ctx: Context = Context::default();
    assert!(CorsPlugin::get().is_none());
    assert_eq!(
        CorsRequestHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let req_uninit: CorsRequestHook = CorsRequestHook::new(&mut stream, &mut uninit_ctx).await;
    assert_eq!(
        req_uninit.handle(&mut stream, &mut uninit_ctx).await,
        Status::Continue
    );
    assert_eq!(
        CorsResponseHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let resp_uninit: CorsResponseHook = CorsResponseHook::new(&mut stream, &mut uninit_ctx).await;
    assert_eq!(
        resp_uninit.handle(&mut stream, &mut uninit_ctx).await,
        Status::Continue
    );
    let _: &CorsPlugin = CorsPlugin::init(CorsConfig::permissive());
    let mut opt_ctx: Context = Context::default();
    opt_ctx
        .get_mut_request()
        .set_method(Method::Options)
        .get_mut_headers()
        .insert(
            ORIGIN.to_owned(),
            VecDeque::from(["https://client.example".to_owned()]),
        );
    assert_eq!(
        CorsRequestHook::try_handle_sync(&mut stream, &mut opt_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        opt_ctx
            .get_response()
            .try_get_header_back(ACCESS_CONTROL_ALLOW_ORIGIN)
            .as_deref(),
        Some("*")
    );
    let mut empty_opt_ctx: Context = Context::default();
    empty_opt_ctx.get_mut_request().set_method(Method::Options);
    assert_eq!(
        CorsRequestHook::try_handle_sync(&mut stream, &mut empty_opt_ctx),
        Some(Status::Continue)
    );
    let mut no_origin_pre: Context = Context::default();
    no_origin_pre
        .get_mut_request()
        .set_method(Method::Options)
        .get_mut_headers()
        .insert(
            ACCESS_CONTROL_REQUEST_METHOD.to_owned(),
            VecDeque::from(["POST".to_owned()]),
        );
    assert_eq!(
        CorsRequestHook::try_handle_sync(&mut stream, &mut no_origin_pre),
        Some(Status::Continue)
    );
    no_origin_pre
        .get_mut_request()
        .get_mut_headers()
        .insert(ORIGIN.to_owned(), VecDeque::from(["   ".to_owned()]));
    assert_eq!(
        CorsRequestHook::try_handle_sync(&mut stream, &mut no_origin_pre),
        Some(Status::Continue)
    );
    let mut get_ctx: Context = Context::default();
    get_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .get_mut_headers()
        .insert(
            ORIGIN.to_owned(),
            VecDeque::from(["https://client.example".to_owned()]),
        );
    assert_eq!(
        CorsRequestHook::try_handle_sync(&mut stream, &mut get_ctx),
        Some(Status::Continue)
    );
    let req_get: CorsRequestHook = CorsRequestHook::new(&mut stream, &mut get_ctx).await;
    assert_eq!(
        req_get.handle(&mut stream, &mut get_ctx).await,
        Status::Continue
    );
    let resp_get: CorsResponseHook = CorsResponseHook::new(&mut stream, &mut get_ctx).await;
    assert_eq!(
        resp_get.handle(&mut stream, &mut get_ctx).await,
        Status::Continue
    );
    assert_eq!(
        CorsResponseHook::try_handle_sync(&mut stream, &mut get_ctx),
        Some(Status::Continue)
    );
    let mut preflight_ctx: Context = Context::default();
    preflight_ctx
        .get_mut_request()
        .set_method(Method::Options)
        .set_version(HttpVersion::Http1_1)
        .get_mut_headers()
        .insert(
            ORIGIN.to_owned(),
            VecDeque::from(["https://client.example".to_owned()]),
        );
    preflight_ctx.get_mut_request().get_mut_headers().insert(
        ACCESS_CONTROL_REQUEST_METHOD.to_owned(),
        VecDeque::from(["POST".to_owned()]),
    );
    assert_eq!(
        CorsRequestHook::try_handle_sync(&mut stream, &mut preflight_ctx),
        None
    );
    let req_fast_pre: CorsRequestHook = CorsRequestHook::new(&mut stream, &mut preflight_ctx).await;
    assert_eq!(
        req_fast_pre.handle(&mut stream, &mut preflight_ctx).await,
        Status::Reject
    );
    let mut slow_pre_ctx: Context = Context::default();
    slow_pre_ctx
        .get_mut_request()
        .set_method(Method::Options)
        .set_version(HttpVersion::Http1_1)
        .get_mut_headers()
        .insert(
            ORIGIN.to_owned(),
            VecDeque::from(["https://client.example".to_owned()]),
        );
    slow_pre_ctx.get_mut_request().get_mut_headers().insert(
        ACCESS_CONTROL_REQUEST_METHOD.to_owned(),
        VecDeque::from(["POST".to_owned()]),
    );
    slow_pre_ctx
        .get_mut_response()
        .set_header("x-preexisting", "1");
    let req_slow_pre: CorsRequestHook = CorsRequestHook::new(&mut stream, &mut slow_pre_ctx).await;
    assert_eq!(
        req_slow_pre.handle(&mut stream, &mut slow_pre_ctx).await,
        Status::Reject
    );
    let custom_fast: CompiledCors = CompiledCors::compile(
        CorsConfig::default()
            .with_allow_origin(AllowOrigin::custom(|_: &str| true))
            .with_allow_headers(["*"])
            .with_allow_private_network(true),
    );
    let mut fp_ctx: Context = Context::default();
    fp_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_version(HttpVersion::Http1_1);
    assert_eq!(
        custom_fast
            .try_send_fast_preflight(&mut stream, &fp_ctx)
            .await,
        None
    );
    fp_ctx
        .get_mut_request()
        .set_method(Method::Options)
        .set_version(HttpVersion::Http1_0);
    assert_eq!(
        custom_fast
            .try_send_fast_preflight(&mut stream, &fp_ctx)
            .await,
        None
    );
    fp_ctx.get_mut_request().set_version(HttpVersion::Http1_1);
    fp_ctx.get_mut_response().set_header("x-a", "1");
    assert_eq!(
        custom_fast
            .try_send_fast_preflight(&mut stream, &fp_ctx)
            .await,
        None
    );
    fp_ctx.get_mut_response().clear_headers();
    assert_eq!(
        custom_fast
            .try_send_fast_preflight(&mut stream, &fp_ctx)
            .await,
        None
    );
    fp_ctx.get_mut_request().get_mut_headers().insert(
        ACCESS_CONTROL_REQUEST_METHOD.to_owned(),
        VecDeque::from(["POST".to_owned()]),
    );
    assert_eq!(
        custom_fast
            .try_send_fast_preflight(&mut stream, &fp_ctx)
            .await,
        None
    );
    fp_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(ORIGIN.to_owned(), VecDeque::from(["   ".to_owned()]));
    assert_eq!(
        custom_fast
            .try_send_fast_preflight(&mut stream, &fp_ctx)
            .await,
        None
    );
    fp_ctx.get_mut_request().get_mut_headers().insert(
        ORIGIN.to_owned(),
        VecDeque::from(["https://bad\r\n.example".to_owned()]),
    );
    assert_eq!(
        custom_fast
            .try_send_fast_preflight(&mut stream, &fp_ctx)
            .await,
        Some(false)
    );
    fp_ctx.get_mut_request().get_mut_headers().insert(
        ORIGIN.to_owned(),
        VecDeque::from(["https://good.example".to_owned()]),
    );
    fp_ctx.get_mut_request().get_mut_headers().insert(
        ACCESS_CONTROL_REQUEST_HEADERS.to_owned(),
        VecDeque::from(["x-one".to_owned()]),
    );
    fp_ctx.get_mut_request().get_mut_headers().insert(
        ACCESS_CONTROL_REQUEST_PRIVATE_NETWORK.to_owned(),
        VecDeque::from(["true".to_owned()]),
    );
    assert_eq!(
        custom_fast
            .try_send_fast_preflight(&mut stream, &fp_ctx)
            .await,
        Some(true)
    );
    let long_origin: String = format!("https://{}.example", "a".repeat(PREFLIGHT_WIRE_STACK_CAP));
    fp_ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(ORIGIN.to_owned(), VecDeque::from([long_origin]));
    assert_eq!(
        custom_fast
            .try_send_fast_preflight(&mut stream, &fp_ctx)
            .await,
        Some(true)
    );
    let fixed_fast: CompiledCors = CompiledCors::compile(
        CorsConfig::default()
            .with_allow_origin(AllowOrigin::custom(|_: &str| true))
            .with_allow_headers(["content-type"])
            .with_allow_private_network(false),
    );
    assert_eq!(
        fixed_fast
            .try_send_fast_preflight(&mut stream, &fp_ctx)
            .await,
        Some(true)
    );
    let mut ctx_large_no_acrm: Context = Context::default();
    ctx_large_no_acrm
        .get_mut_request()
        .set_method(Method::Options);
    for i in 0..20usize {
        ctx_large_no_acrm
            .get_mut_request()
            .get_mut_headers()
            .insert(format!("x-h-{i}"), VecDeque::from(["1".to_owned()]));
    }
    assert_eq!(
        CorsRequestHook::try_handle_sync(&mut stream, &mut ctx_large_no_acrm),
        Some(Status::Continue)
    );
    let mut ctx_large_acrm: Context = Context::default();
    ctx_large_acrm.get_mut_request().set_method(Method::Options);
    for i in 0..20usize {
        ctx_large_acrm
            .get_mut_request()
            .get_mut_headers()
            .insert(format!("x-h-{i}"), VecDeque::from(["1".to_owned()]));
    }
    ctx_large_acrm.get_mut_request().get_mut_headers().insert(
        ORIGIN.to_owned(),
        VecDeque::from([concat!("https:", "/", "/", "a.com").to_owned()]),
    );
    ctx_large_acrm.get_mut_request().get_mut_headers().insert(
        ACCESS_CONTROL_REQUEST_METHOD.to_owned(),
        VecDeque::from(["POST".to_owned()]),
    );
    assert_eq!(
        CorsRequestHook::try_handle_sync(&mut stream, &mut ctx_large_acrm),
        None
    );
    let mut ctx_large_acrm_no_orig: Context = Context::default();
    ctx_large_acrm_no_orig
        .get_mut_request()
        .set_method(Method::Options);
    for i in 0..20usize {
        ctx_large_acrm_no_orig
            .get_mut_request()
            .get_mut_headers()
            .insert(format!("x-h-{i}"), VecDeque::from(["1".to_owned()]));
    }
    ctx_large_acrm_no_orig
        .get_mut_request()
        .get_mut_headers()
        .insert(
            ACCESS_CONTROL_REQUEST_METHOD.to_owned(),
            VecDeque::from(["POST".to_owned()]),
        );
    assert_eq!(
        CorsRequestHook::try_handle_sync(&mut stream, &mut ctx_large_acrm_no_orig),
        Some(Status::Continue)
    );
    let mut ctx_small_opts_other: Context = Context::default();
    ctx_small_opts_other
        .get_mut_request()
        .set_method(Method::Options);
    ctx_small_opts_other
        .get_mut_request()
        .get_mut_headers()
        .insert(
            "host".to_owned(),
            VecDeque::from(["example.com".to_owned()]),
        );
    assert_eq!(
        CorsRequestHook::try_handle_sync(&mut stream, &mut ctx_small_opts_other),
        Some(Status::Continue)
    );
    let mut ctx_small_opts_len_coll: Context = Context::default();
    ctx_small_opts_len_coll
        .get_mut_request()
        .set_method(Method::Options);
    ctx_small_opts_len_coll
        .get_mut_request()
        .get_mut_headers()
        .insert("accept".to_owned(), VecDeque::from(["*/*".to_owned()]));
    ctx_small_opts_len_coll
        .get_mut_request()
        .get_mut_headers()
        .insert(
            "x-len-29-header-xxxxxxxxxxxxx".to_owned(),
            VecDeque::from(["1".to_owned()]),
        );
    assert_eq!(
        CorsRequestHook::try_handle_sync(&mut stream, &mut ctx_small_opts_len_coll),
        Some(Status::Continue)
    );
    drop(stream);
    drop(client);
    drop(listener);
}

#[test]
fn test_cors_helpers_allow_origin_variants_and_all_preflight_branches() {
    let empty_req: Request = Request::default();
    assert_eq!(request_header_back(&empty_req, ORIGIN), None);
    assert!(!ends_with_ignore_ascii_case("a", ".example.com"));
    assert_eq!(extract_origin_host("no-scheme"), "");
    assert_eq!(extract_origin_host("https://[::1]:8080/p"), "[::1]");
    assert_eq!(extract_origin_host("https://[::1"), "");
    assert_eq!(extract_origin_host("https://a.com:80/p"), "a.com");
    let mut vary_resp: Response = Response::default();
    let _: Option<VecDeque<String>> = vary_resp
        .get_mut_headers()
        .insert(VARY.to_owned(), VecDeque::new());
    merge_vary_header(&mut vary_resp, VARY_ORIGIN);
    merge_vary_header(&mut vary_resp, "origin");
    merge_vary_header(&mut vary_resp, VARY_PREFLIGHT_METHOD);
    assert_eq!(
        vary_resp.try_get_header_back(VARY).as_deref(),
        Some("Origin, Access-Control-Request-Method")
    );
    let mut opts_empty_ctx: Context = Context::default();
    opts_empty_ctx.get_mut_request().set_method(Method::Options);
    let any_cors: CompiledCors = CompiledCors::compile(CorsConfig::default());
    assert!(!any_cors.apply_request(&mut opts_empty_ctx));
    assert!(should_mirror_request_headers(&[]));
    assert!(is_valid_cors_header_value("a\tb"));
    assert!(!is_valid_cors_header_value("a\rb"));
    assert!(!is_valid_cors_header_value("a\x7fb"));
    assert!(has_ascii_uppercase_simd(b"0123456789abcdefZ"));
    assert!(!has_ascii_uppercase_simd(b"0123456789abcdefz"));
    assert_eq!(format!("{:?}", AllowOrigin::Any), DEBUG_ALLOW_ORIGIN_ANY);
    let exact_many_list: Vec<String> = (0..10usize)
        .map(|i: usize| format!("https://host{i}.example.com"))
        .collect();
    let mut exact_inputs: Vec<String> = exact_many_list.clone();
    exact_inputs.push("   ".to_owned());
    let long_allowed: String =
        format!("https://{}.example.com", "b".repeat(ORIGIN_LOWER_STACK_CAP));
    exact_inputs.push(long_allowed.clone());
    let exact_policy: AllowOrigin = AllowOrigin::exact(exact_inputs);
    assert!(format!("{exact_policy:?}").contains(DEBUG_ALLOW_ORIGIN_EXACT));
    assert!(!exact_policy.is_allowed("   "));
    assert!(exact_policy.is_allowed("https://host0.example.com"));
    assert!(!exact_policy.is_allowed("https://missing.example.com"));
    assert!(exact_policy.is_allowed("https://HOST0.example.com"));
    assert!(exact_policy.is_allowed(&long_allowed.to_ascii_uppercase()));
    let suffix_policy: AllowOrigin = AllowOrigin::suffix([".example.com", "bare.test", "   "]);
    assert!(format!("{suffix_policy:?}").contains(DEBUG_ALLOW_ORIGIN_SUFFIX));
    assert!(!suffix_policy.is_allowed("no-scheme"));
    assert!(suffix_policy.is_allowed("https://example.com"));
    assert!(suffix_policy.is_allowed("https://sub.example.com"));
    assert!(suffix_policy.is_allowed("https://bare.test"));
    let custom_policy: AllowOrigin = AllowOrigin::custom(|o: &str| !o.is_empty());
    assert!(format!("{custom_policy:?}").contains(DEBUG_ALLOW_ORIGIN_CUSTOM));
    let invalid_cfg: CompiledCors = CompiledCors::compile(
        CorsConfig::default()
            .with_allow_methods(["GET\r\nBAD"])
            .with_expose_headers(["X-Bad\r\nHdr"])
            .with_max_age_secs(None)
            .with_allow_origin(exact_policy.clone()),
    );
    assert!(invalid_cfg.get_config().try_get_max_age_secs().is_none());
    let mut empty_origin_res: Option<&str> = invalid_cfg.resolve_origin("   ");
    assert_eq!(empty_origin_res, None);
    empty_origin_res = invalid_cfg.resolve_origin("https://host0.example.com");
    assert_eq!(empty_origin_res, Some("https://host0.example.com"));
    let small_exact: CompiledCors = CompiledCors::compile(CorsConfig::strict(["https://a.io"]));
    assert_eq!(small_exact.resolve_origin("https://b.io"), None);
    let any_expose: CompiledCors =
        CompiledCors::compile(CorsConfig::permissive().with_expose_headers(["x-exp"]));
    let mut ctx_any: Context = Context::default();
    any_expose.apply_non_preflight(&mut ctx_any);
    ctx_any
        .get_mut_request()
        .get_mut_headers()
        .insert(ORIGIN.to_owned(), VecDeque::from(["   ".to_owned()]));
    any_expose.apply_non_preflight(&mut ctx_any);
    ctx_any.get_mut_request().get_mut_headers().insert(
        ORIGIN.to_owned(),
        VecDeque::from(["https://c.io".to_owned()]),
    );
    any_expose.apply_non_preflight(&mut ctx_any);
    assert_eq!(
        ctx_any
            .get_response()
            .try_get_header_back(ACCESS_CONTROL_EXPOSE_HEADERS)
            .as_deref(),
        Some("x-exp")
    );
    any_expose.apply_non_preflight(&mut ctx_any);
    any_expose.ensure_response_headers(&mut ctx_any);
    let custom_all: CompiledCors = CompiledCors::compile(
        CorsConfig::default()
            .with_allow_origin(AllowOrigin::custom(|o: &str| !o.starts_with("deny")))
            .with_allow_credentials(true)
            .with_expose_headers(["x-exp"])
            .with_allow_methods(["GET", "POST"])
            .with_allow_headers(["x-fixed"])
            .with_max_age_secs(Some(30))
            .with_allow_private_network(true),
    );
    let mut ctx_np: Context = Context::default();
    ctx_np
        .get_mut_request()
        .get_mut_headers()
        .insert(ORIGIN.to_owned(), VecDeque::from(["deny-me".to_owned()]));
    custom_all.apply_non_preflight(&mut ctx_np);
    let long_ok: String = format!("https://{}.io", "z".repeat(ORIGIN_LOWER_STACK_CAP));
    ctx_np
        .get_mut_request()
        .get_mut_headers()
        .insert(ORIGIN.to_owned(), VecDeque::from([long_ok.clone()]));
    custom_all.apply_non_preflight(&mut ctx_np);
    custom_all.apply_non_preflight(&mut ctx_np);
    let mut ctx_bad_val: Context = Context::default();
    ctx_bad_val.get_mut_request().get_mut_headers().insert(
        ORIGIN.to_owned(),
        VecDeque::from(["https://bad\r\n.io".to_owned()]),
    );
    let no_cred_custom: CompiledCors = CompiledCors::compile(
        CorsConfig::default()
            .with_allow_origin(AllowOrigin::custom(|_: &str| true))
            .with_allow_credentials(false)
            .with_allow_methods(Vec::<String>::new())
            .with_allow_headers(["x-fixed"])
            .with_max_age_secs(None),
    );
    no_cred_custom.apply_non_preflight(&mut ctx_bad_val);
    let mut ctx_np_nonempty: Context = Context::default();
    ctx_np_nonempty.get_mut_request().get_mut_headers().insert(
        ORIGIN.to_owned(),
        VecDeque::from(["https://ok.io".to_owned()]),
    );
    ctx_np_nonempty.get_mut_response().set_header("x-init", "1");
    no_cred_custom.apply_non_preflight(&mut ctx_np_nonempty);
    let mut pre_no_origin: Context = Context::default();
    pre_no_origin
        .get_mut_request()
        .set_method(Method::Options)
        .get_mut_headers()
        .insert(
            ACCESS_CONTROL_REQUEST_METHOD.to_owned(),
            VecDeque::from(["POST".to_owned()]),
        );
    assert!(!custom_all.apply_request(&mut pre_no_origin));
    pre_no_origin
        .get_mut_request()
        .get_mut_headers()
        .insert(ORIGIN.to_owned(), VecDeque::from(["deny-me".to_owned()]));
    assert!(!custom_all.apply_request(&mut pre_no_origin));
    let mut pre_wild: Context = Context::default();
    pre_wild
        .get_mut_request()
        .set_method(Method::Options)
        .get_mut_headers()
        .insert(
            ORIGIN.to_owned(),
            VecDeque::from(["https://ok.io".to_owned()]),
        );
    pre_wild.get_mut_request().get_mut_headers().insert(
        ACCESS_CONTROL_REQUEST_METHOD.to_owned(),
        VecDeque::from(["POST".to_owned()]),
    );
    let wild_mirror: CompiledCors = CompiledCors::compile(CorsConfig::permissive());
    assert!(wild_mirror.apply_request(&mut pre_wild));
    pre_wild.get_mut_request().get_mut_headers().insert(
        ACCESS_CONTROL_REQUEST_HEADERS.to_owned(),
        VecDeque::from(["bad\r\nhdr".to_owned()]),
    );
    pre_wild.get_mut_response().clear_headers();
    assert!(wild_mirror.apply_request(&mut pre_wild));
    let mut pre_bad_orig: Context = Context::default();
    pre_bad_orig
        .get_mut_request()
        .set_method(Method::Options)
        .get_mut_headers()
        .insert(
            ORIGIN.to_owned(),
            VecDeque::from(["https://bad\r\n.io".to_owned()]),
        );
    pre_bad_orig.get_mut_request().get_mut_headers().insert(
        ACCESS_CONTROL_REQUEST_METHOD.to_owned(),
        VecDeque::from(["POST".to_owned()]),
    );
    assert!(no_cred_custom.apply_request(&mut pre_bad_orig));
    let mut pre_long: Context = Context::default();
    pre_long
        .get_mut_request()
        .set_method(Method::Options)
        .get_mut_headers()
        .insert(ORIGIN.to_owned(), VecDeque::from([long_ok]));
    pre_long.get_mut_request().get_mut_headers().insert(
        ACCESS_CONTROL_REQUEST_METHOD.to_owned(),
        VecDeque::from(["POST".to_owned()]),
    );
    pre_long.get_mut_request().get_mut_headers().insert(
        ACCESS_CONTROL_REQUEST_PRIVATE_NETWORK.to_owned(),
        VecDeque::from(["true".to_owned()]),
    );
    pre_long.get_mut_response().set_header("x-pre", "1");
    assert!(custom_all.apply_request(&mut pre_long));
    assert!(custom_all.apply_request(&mut pre_long));
    let mut pre_nonempty_min: Context = Context::default();
    pre_nonempty_min
        .get_mut_request()
        .set_method(Method::Options)
        .get_mut_headers()
        .insert(
            ORIGIN.to_owned(),
            VecDeque::from(["https://ok.io".to_owned()]),
        );
    pre_nonempty_min.get_mut_request().get_mut_headers().insert(
        ACCESS_CONTROL_REQUEST_METHOD.to_owned(),
        VecDeque::from(["POST".to_owned()]),
    );
    pre_nonempty_min.get_mut_request().get_mut_headers().insert(
        ACCESS_CONTROL_REQUEST_HEADERS.to_owned(),
        VecDeque::from(["x-req".to_owned()]),
    );
    pre_nonempty_min.get_mut_response().set_header("x-pre", "1");
    let min_wild: CompiledCors = CompiledCors::compile(
        CorsConfig::permissive()
            .with_allow_methods(Vec::<String>::new())
            .with_max_age_secs(None),
    );
    assert!(min_wild.apply_request(&mut pre_nonempty_min));
    assert!(min_wild.apply_request(&mut pre_nonempty_min));
    let mut pre_nonempty_no_req_hdrs: Context = Context::default();
    pre_nonempty_no_req_hdrs
        .get_mut_request()
        .set_method(Method::Options)
        .get_mut_headers()
        .insert(
            ORIGIN.to_owned(),
            VecDeque::from(["https://ok.io".to_owned()]),
        );
    pre_nonempty_no_req_hdrs
        .get_mut_request()
        .get_mut_headers()
        .insert(
            ACCESS_CONTROL_REQUEST_METHOD.to_owned(),
            VecDeque::from(["POST".to_owned()]),
        );
    pre_nonempty_no_req_hdrs
        .get_mut_response()
        .set_header("x-pre", "1");
    assert!(min_wild.apply_request(&mut pre_nonempty_no_req_hdrs));
}

#[test]
fn test_cors_single_header_and_origin_trim_fast_paths() {
    let compiled: CompiledCors = CompiledCors::compile(CorsConfig::permissive());
    let mut ctx_empty: Context = Context::default();
    ctx_empty
        .get_mut_request()
        .get_mut_headers()
        .insert(ORIGIN.to_owned(), VecDeque::from([String::new()]));
    assert!(!compiled.apply_request(&mut ctx_empty));
    assert!(
        !ctx_empty
            .get_response()
            .has_header(ACCESS_CONTROL_ALLOW_ORIGIN)
    );
    let mut ctx_space: Context = Context::default();
    ctx_space.get_mut_request().get_mut_headers().insert(
        ORIGIN.to_owned(),
        VecDeque::from([" https://ok.io".to_owned()]),
    );
    assert!(!compiled.apply_request(&mut ctx_space));
    assert!(
        ctx_space
            .get_response()
            .has_header(ACCESS_CONTROL_ALLOW_ORIGIN)
    );
    let mut ctx_one_other: Context = Context::default();
    ctx_one_other.get_mut_request().get_mut_headers().insert(
        ORIGIN.to_owned(),
        VecDeque::from(["https://ok.io".to_owned()]),
    );
    ctx_one_other.get_mut_response().set_header("x-other", "1");
    compiled.ensure_response_headers(&mut ctx_one_other);
    assert!(
        ctx_one_other
            .get_response()
            .has_header(ACCESS_CONTROL_ALLOW_ORIGIN)
    );
    let mut ctx_two_other: Context = Context::default();
    ctx_two_other.get_mut_request().get_mut_headers().insert(
        ORIGIN.to_owned(),
        VecDeque::from(["https://ok.io".to_owned()]),
    );
    ctx_two_other
        .get_mut_response()
        .set_header("x-one", "1")
        .set_header("x-two", "2");
    compiled.ensure_response_headers(&mut ctx_two_other);
    assert!(
        ctx_two_other
            .get_response()
            .has_header(ACCESS_CONTROL_ALLOW_ORIGIN)
    );
    let mut resp_long_vary: Response = Response::default();
    resp_long_vary.set_header(VARY, "Accept-Encoding, X-Custom-Header-Long");
    merge_vary_header(&mut resp_long_vary, "Origin");
    assert_eq!(
        resp_long_vary.try_get_header_back(VARY).as_deref(),
        Some("Accept-Encoding, X-Custom-Header-Long, Origin")
    );
    let mut resp_long_no_comma: Response = Response::default();
    resp_long_no_comma.set_header(VARY, "Accept-Encoding-Custom-Long-Header");
    merge_vary_header(&mut resp_long_no_comma, "Origin");
    assert_eq!(
        resp_long_no_comma.try_get_header_back(VARY).as_deref(),
        Some("Accept-Encoding-Custom-Long-Header, Origin")
    );
    let mut resp_short_comma: Response = Response::default();
    resp_short_comma.set_header(VARY, "Accept, Host");
    merge_vary_header(&mut resp_short_comma, "Origin");
    assert_eq!(
        resp_short_comma.try_get_header_back(VARY).as_deref(),
        Some("Accept, Host, Origin")
    );
}

#[test]
fn test_wave14_branch_coverage() {
    assert_eq!(extract_origin_host("http:"), "");
    let origin_a: String = format!("https:{}{}a.com", '/', '/');
    let empty_exact: AllowOrigin = AllowOrigin::exact([""]);
    assert!(!empty_exact.is_allowed(&origin_a));
    let mut large_req: Request = Request::default();
    for i in 0..20usize {
        large_req
            .get_mut_headers()
            .insert(format!("x-h-{i}"), VecDeque::from(["1".to_owned()]));
    }
    assert_eq!(request_header_back(&large_req, ORIGIN), None);
    large_req
        .get_mut_headers()
        .insert(ORIGIN.to_owned(), VecDeque::from([origin_a.clone()]));
    assert_eq!(
        request_header_back(&large_req, ORIGIN),
        Some(origin_a.as_str())
    );
    let mut large_vary_resp: Response = Response::default();
    for i in 0..20usize {
        large_vary_resp.set_header(format!("x-r-{i}"), "1");
    }
    large_vary_resp.set_header(VARY, "Accept-Encoding");
    merge_vary_header(&mut large_vary_resp, VARY_ORIGIN);
    assert_eq!(
        large_vary_resp.try_get_header_back(VARY).as_deref(),
        Some("Accept-Encoding, Origin")
    );
    let cors_pna: CompiledCors = CompiledCors::compile(
        CorsConfig::default()
            .with_allow_origin(AllowOrigin::Any)
            .with_allow_headers(["*"])
            .with_allow_private_network(true),
    );
    let mut ctx_opts_small_pna: Context = Context::default();
    ctx_opts_small_pna
        .get_mut_request()
        .set_method(Method::Options);
    ctx_opts_small_pna
        .get_mut_request()
        .get_mut_headers()
        .insert(
            "host".to_owned(),
            VecDeque::from(["example.com".to_owned()]),
        );
    ctx_opts_small_pna
        .get_mut_request()
        .get_mut_headers()
        .insert(ORIGIN.to_owned(), VecDeque::from([origin_a.clone()]));
    ctx_opts_small_pna
        .get_mut_request()
        .get_mut_headers()
        .insert(
            ACCESS_CONTROL_REQUEST_METHOD.to_owned(),
            VecDeque::from(["POST".to_owned()]),
        );
    assert!(cors_pna.apply_request(&mut ctx_opts_small_pna));
    let mut ctx_opts_no_acrm: Context = Context::default();
    ctx_opts_no_acrm
        .get_mut_request()
        .set_method(Method::Options);
    ctx_opts_no_acrm
        .get_mut_request()
        .get_mut_headers()
        .insert(ORIGIN.to_owned(), VecDeque::from([origin_a.clone()]));
    assert!(!cors_pna.apply_request(&mut ctx_opts_no_acrm));
    let mut ctx_large_no_acrm: Context = Context::default();
    ctx_large_no_acrm
        .get_mut_request()
        .set_method(Method::Options);
    for i in 0..20usize {
        ctx_large_no_acrm
            .get_mut_request()
            .get_mut_headers()
            .insert(format!("x-h-{i}"), VecDeque::from(["1".to_owned()]));
    }
    assert!(!cors_pna.apply_request(&mut ctx_large_no_acrm));
    let mut ctx_large_pre: Context = Context::default();
    ctx_large_pre.get_mut_request().set_method(Method::Options);
    for i in 0..20usize {
        ctx_large_pre
            .get_mut_request()
            .get_mut_headers()
            .insert(format!("x-h-{i}"), VecDeque::from(["1".to_owned()]));
    }
    let long_acrh: String = "x-custom-hdr,".repeat(25);
    ctx_large_pre
        .get_mut_request()
        .get_mut_headers()
        .insert(ORIGIN.to_owned(), VecDeque::from([origin_a]));
    ctx_large_pre.get_mut_request().get_mut_headers().insert(
        ACCESS_CONTROL_REQUEST_METHOD.to_owned(),
        VecDeque::from(["POST".to_owned()]),
    );
    ctx_large_pre.get_mut_request().get_mut_headers().insert(
        ACCESS_CONTROL_REQUEST_HEADERS.to_owned(),
        VecDeque::from([long_acrh]),
    );
    ctx_large_pre.get_mut_request().get_mut_headers().insert(
        ACCESS_CONTROL_REQUEST_PRIVATE_NETWORK.to_owned(),
        VecDeque::from(["true".to_owned()]),
    );
    assert!(cors_pna.apply_request(&mut ctx_large_pre));
    let cors_fixed: CompiledCors = CompiledCors::compile(
        CorsConfig::default()
            .with_allow_origin(AllowOrigin::Any)
            .with_allow_headers(["content-type"])
            .with_allow_private_network(false),
    );
    ctx_large_pre.get_mut_response().get_mut_headers().clear();
    assert!(cors_fixed.apply_request(&mut ctx_large_pre));
    let mut ctx_large_resp: Context = Context::default();
    for i in 0..20usize {
        ctx_large_resp
            .get_mut_response()
            .set_header(format!("x-r-{i}"), "1");
    }
    cors_fixed.ensure_response_headers(&mut ctx_large_resp);
    ctx_large_resp
        .get_mut_response()
        .set_header(ACCESS_CONTROL_ALLOW_ORIGIN, "*");
    cors_fixed.ensure_response_headers(&mut ctx_large_resp);

    assert_eq!(
        extract_origin_host(concat!("http:", "/", "/", "example.com:8080/path")),
        "example.com"
    );
    let bad_exact: CompiledCors =
        CompiledCors::compile(CorsConfig::default().with_allow_origin(AllowOrigin::exact([
            concat!("https:", "/", "/", "bad\r\n.io"),
        ])));
    let mut bad_ex_ctx: Context = Context::default();
    bad_ex_ctx.get_mut_request().get_mut_headers().insert(
        ORIGIN.to_owned(),
        VecDeque::from([concat!("https:", "/", "/", "bad\r\n.io").to_owned()]),
    );
    assert!(!bad_exact.apply_request(&mut bad_ex_ctx));

    let long_origin: String = format!(
        "{}{}.example.com",
        concat!("https:", "/", "/"),
        "a".repeat(260)
    );
    let long_origin_upper: String = long_origin.to_ascii_uppercase();
    let exact_small_cors: CompiledCors =
        CompiledCors::compile(CorsConfig::default().with_allow_origin(AllowOrigin::exact([
            concat!("https:", "/", "/", "a.io"),
            concat!("https:", "/", "/", "app.example.com"),
            long_origin.as_str(),
        ])));
    assert!(
        exact_small_cors
            .resolve_origin(concat!("https:", "/", "/", "app.example.com"))
            .is_some()
    );
    assert!(
        exact_small_cors
            .resolve_origin(concat!("https:", "/", "/", "short.xyz"))
            .is_none()
    );
    let mut ctx_ex_len_miss: Context = Context::default();
    ctx_ex_len_miss.get_mut_request().get_mut_headers().insert(
        ORIGIN.to_owned(),
        VecDeque::from([concat!("https:", "/", "/", "short.xyz").to_owned()]),
    );
    assert!(!exact_small_cors.apply_request(&mut ctx_ex_len_miss));
    let mut ctx_ex_empty: Context = Context::default();
    ctx_ex_empty
        .get_mut_request()
        .get_mut_headers()
        .insert(ORIGIN.to_owned(), VecDeque::from(["   ".to_owned()]));
    assert!(!exact_small_cors.apply_request(&mut ctx_ex_empty));
    let mut ctx_ex_ci: Context = Context::default();
    ctx_ex_ci.get_mut_request().get_mut_headers().insert(
        ORIGIN.to_owned(),
        VecDeque::from([concat!("HTTPS:", "/", "/", "APP.EXAMPLE.COM").to_owned()]),
    );
    assert!(!exact_small_cors.apply_request(&mut ctx_ex_ci));
    assert!(
        ctx_ex_ci
            .get_response()
            .has_header(ACCESS_CONTROL_ALLOW_ORIGIN)
    );
    let mut ctx_ex_long_ci: Context = Context::default();
    ctx_ex_long_ci
        .get_mut_request()
        .get_mut_headers()
        .insert(ORIGIN.to_owned(), VecDeque::from([long_origin_upper]));
    assert!(!exact_small_cors.apply_request(&mut ctx_ex_long_ci));
    assert!(
        ctx_ex_long_ci
            .get_response()
            .has_header(ACCESS_CONTROL_ALLOW_ORIGIN)
    );
    let mut ctx_ex_same_len_miss: Context = Context::default();
    ctx_ex_same_len_miss
        .get_mut_request()
        .get_mut_headers()
        .insert(
            ORIGIN.to_owned(),
            VecDeque::from([concat!("https:", "/", "/", "bad.example.com").to_owned()]),
        );
    assert!(!exact_small_cors.apply_request(&mut ctx_ex_same_len_miss));
    assert!(
        !ctx_ex_same_len_miss
            .get_response()
            .has_header(ACCESS_CONTROL_ALLOW_ORIGIN)
    );
}

#[tokio::test]
async fn test_wave16_cors_preflight_large_map_and_wildcard_empty_origin() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let _client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let mut stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);

    let origin_a: String = concat!("https:", "/", "/", "a.com").to_owned();
    let cors_pna: CompiledCors = CompiledCors::compile(
        CorsConfig::default()
            .with_allow_origin(AllowOrigin::Any)
            .with_allow_headers(["*"])
            .with_allow_private_network(true),
    );
    let mut ctx_large_no_acrm: Context = Context::default();
    ctx_large_no_acrm
        .get_mut_request()
        .set_method(Method::Options);
    for i in 0..20usize {
        ctx_large_no_acrm
            .get_mut_request()
            .get_mut_headers()
            .insert(format!("x-h-{i}"), VecDeque::from(["1".to_owned()]));
    }
    assert_eq!(
        cors_pna
            .try_send_fast_preflight(&mut stream, &ctx_large_no_acrm)
            .await,
        None
    );

    let mut ctx_large_acrm: Context = Context::default();
    ctx_large_acrm.get_mut_request().set_method(Method::Options);
    for i in 0..20usize {
        ctx_large_acrm
            .get_mut_request()
            .get_mut_headers()
            .insert(format!("x-h-{i}"), VecDeque::from(["1".to_owned()]));
    }
    ctx_large_acrm
        .get_mut_request()
        .get_mut_headers()
        .insert(ORIGIN.to_owned(), VecDeque::from([origin_a.clone()]));
    ctx_large_acrm.get_mut_request().get_mut_headers().insert(
        ACCESS_CONTROL_REQUEST_METHOD.to_owned(),
        VecDeque::from(["POST".to_owned()]),
    );
    ctx_large_acrm.get_mut_request().get_mut_headers().insert(
        ACCESS_CONTROL_REQUEST_HEADERS.to_owned(),
        VecDeque::from(["x-req".to_owned()]),
    );
    ctx_large_acrm.get_mut_request().get_mut_headers().insert(
        ACCESS_CONTROL_REQUEST_PRIVATE_NETWORK.to_owned(),
        VecDeque::from(["true".to_owned()]),
    );
    assert_eq!(
        cors_pna
            .try_send_fast_preflight(&mut stream, &ctx_large_acrm)
            .await,
        Some(true)
    );

    let cors_wild_fixed: CompiledCors = CompiledCors::compile(
        CorsConfig::default()
            .with_allow_origin(AllowOrigin::Any)
            .with_allow_headers(["content-type"])
            .with_allow_private_network(false),
    );
    assert_eq!(
        cors_wild_fixed
            .try_send_fast_preflight(&mut stream, &ctx_large_acrm)
            .await,
        Some(true)
    );

    let mut ctx_wild_blank: Context = Context::default();
    ctx_wild_blank.get_mut_request().set_method(Method::Options);
    ctx_wild_blank
        .get_mut_request()
        .get_mut_headers()
        .insert(ORIGIN.to_owned(), VecDeque::from(["   ".to_owned()]));
    ctx_wild_blank.get_mut_request().get_mut_headers().insert(
        ACCESS_CONTROL_REQUEST_METHOD.to_owned(),
        VecDeque::from(["POST".to_owned()]),
    );
    assert_eq!(
        cors_wild_fixed
            .try_send_fast_preflight(&mut stream, &ctx_wild_blank)
            .await,
        None
    );

    let cors_wild_fixed_pna: CompiledCors = CompiledCors::compile(
        CorsConfig::default()
            .with_allow_origin(AllowOrigin::Any)
            .with_allow_headers(["content-type"])
            .with_allow_private_network(true),
    );
    let mut ctx_small_pna_fast: Context = Context::default();
    ctx_small_pna_fast
        .get_mut_request()
        .set_method(Method::Options);
    ctx_small_pna_fast
        .get_mut_request()
        .get_mut_headers()
        .insert(
            "host".to_owned(),
            VecDeque::from(["example.com".to_owned()]),
        );
    ctx_small_pna_fast
        .get_mut_request()
        .get_mut_headers()
        .insert(ORIGIN.to_owned(), VecDeque::from([origin_a]));
    ctx_small_pna_fast
        .get_mut_request()
        .get_mut_headers()
        .insert(
            ACCESS_CONTROL_REQUEST_METHOD.to_owned(),
            VecDeque::from(["POST".to_owned()]),
        );
    ctx_small_pna_fast
        .get_mut_request()
        .get_mut_headers()
        .insert(
            ACCESS_CONTROL_REQUEST_PRIVATE_NETWORK.to_owned(),
            VecDeque::from(["true".to_owned()]),
        );
    assert_eq!(
        cors_wild_fixed_pna
            .try_send_fast_preflight(&mut stream, &ctx_small_pna_fast)
            .await,
        Some(true)
    );
    assert_eq!(
        cors_pna
            .try_send_fast_preflight(&mut stream, &ctx_small_pna_fast)
            .await,
        Some(true)
    );
}

#[tokio::test]
async fn test_cors_wave27_prefilter_upsert_and_length_guards() {
    let empty_ex_cors: CompiledCors =
        CompiledCors::compile(CorsConfig::default().with_allow_origin(AllowOrigin::exact([""])));
    assert_eq!(empty_ex_cors.resolve_origin("https://a.io"), None);
    let exact_cors: CompiledCors = CompiledCors::compile(
        CorsConfig::default()
            .with_allow_origin(AllowOrigin::exact(["https://a.io", "https://a.ix"])),
    );
    assert_eq!(exact_cors.resolve_origin("https://a.iz"), None);
    assert_eq!(exact_cors.resolve_origin("https://b.io"), None);
    assert_eq!(exact_cors.resolve_origin("https://b.ix"), None);
    let mut ctx_np_last_miss: Context = Context::default();
    ctx_np_last_miss.get_mut_request().get_mut_headers().insert(
        ORIGIN.to_owned(),
        VecDeque::from(["https://a.iz".to_owned()]),
    );
    assert!(!exact_cors.apply_request(&mut ctx_np_last_miss));
    let mut ctx_np_last_same_miss: Context = Context::default();
    ctx_np_last_same_miss
        .get_mut_request()
        .get_mut_headers()
        .insert(
            ORIGIN.to_owned(),
            VecDeque::from(["https://b.ix".to_owned()]),
        );
    assert!(!exact_cors.apply_request(&mut ctx_np_last_same_miss));
    let mut resp_up: Response = Response::default();
    let _: Option<VecDeque<String>> = resp_up
        .get_mut_headers()
        .insert("x-slot".to_owned(), VecDeque::new());
    upsert_response_header_fast(&mut resp_up, "x-slot", "v1");
    upsert_response_header_fast(&mut resp_up, "x-slot", "v1");
    upsert_response_header_fast(&mut resp_up, "x-slot", "v2");
    assert_eq!(resp_up.try_get_header_back("x-slot").as_deref(), Some("v2"));
    let mut resp_large: Response = Response::default();
    for i in 0..20usize {
        resp_large.set_header(format!("x-r-{i}"), "1");
    }
    upsert_response_header_fast(&mut resp_large, "x-slot", "v3");
    assert_eq!(
        resp_large.try_get_header_back("x-slot").as_deref(),
        Some("v3")
    );
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let _client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let mut stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    let cors_pna: CompiledCors = CompiledCors::compile(
        CorsConfig::default()
            .with_allow_origin(AllowOrigin::Any)
            .with_allow_headers(["*"])
            .with_allow_private_network(true),
    );
    let cors_no_pna: CompiledCors = CompiledCors::compile(
        CorsConfig::default()
            .with_allow_origin(AllowOrigin::Any)
            .with_allow_headers(["content-type"])
            .with_allow_private_network(false),
    );
    let mut ctx_collision: Context = Context::default();
    ctx_collision.get_mut_request().set_method(Method::Options);
    ctx_collision
        .get_mut_request()
        .get_mut_headers()
        .insert("accept".to_owned(), VecDeque::from(["*/*".to_owned()]));
    ctx_collision.get_mut_request().get_mut_headers().insert(
        "x-len-29-header-xxxxxxxxxxxxx".to_owned(),
        VecDeque::from(["1".to_owned()]),
    );
    ctx_collision.get_mut_request().get_mut_headers().insert(
        "x-len-30-header-xxxxxxxxxxxxxx".to_owned(),
        VecDeque::from(["1".to_owned()]),
    );
    ctx_collision.get_mut_request().get_mut_headers().insert(
        "x-len-38-header-xxxxxxxxxxxxxxxxxxxxxx".to_owned(),
        VecDeque::from(["1".to_owned()]),
    );
    assert!(!cors_pna.apply_request(&mut ctx_collision));
    assert!(!cors_no_pna.apply_request(&mut ctx_collision));
    assert_eq!(
        cors_pna
            .try_send_fast_preflight(&mut stream, &ctx_collision)
            .await,
        None
    );
    assert_eq!(
        cors_no_pna
            .try_send_fast_preflight(&mut stream, &ctx_collision)
            .await,
        None
    );
    assert_eq!(
        CorsRequestHook::try_handle_sync(&mut stream, &mut ctx_collision),
        Some(Status::Continue)
    );
    ctx_collision.get_mut_request().get_mut_headers().insert(
        ACCESS_CONTROL_REQUEST_PRIVATE_NETWORK.to_owned(),
        VecDeque::from(["true".to_owned()]),
    );
    ctx_collision.get_mut_request().get_mut_headers().insert(
        ACCESS_CONTROL_REQUEST_HEADERS.to_owned(),
        VecDeque::from(["x-req".to_owned()]),
    );
    assert!(!cors_no_pna.apply_request(&mut ctx_collision));
    assert_eq!(
        cors_no_pna
            .try_send_fast_preflight(&mut stream, &ctx_collision)
            .await,
        None
    );
}
