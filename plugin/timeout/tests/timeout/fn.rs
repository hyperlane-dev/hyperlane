use super::*;

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    path_matches_prefix_bytes(path.as_bytes(), prefix.as_bytes())
}

fn put_req_header(req: &mut Request, key: &str, value: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(key.to_owned(), dq);
}

#[test]
fn test_timeout_budget_resolution_and_clamping() {
    let config: TimeoutConfig = TimeoutConfig::default()
        .with_default_timeout_ms(10_000)
        .with_prefix_timeout("/reports", 60_000)
        .with_prefix_timeout("/stream", 0);
    let plugin: TimeoutPlugin = TimeoutPlugin::new(config);
    let mut default_req: Request = Request::default();
    default_req.set_path("/api/users".to_owned());
    assert_eq!(plugin.resolve_budget_ms(&default_req), 10_000);
    let mut clamped_req: Request = Request::default();
    clamped_req.set_path("/api/users".to_owned());
    put_req_header(&mut clamped_req, "x-request-timeout", "2s");
    assert_eq!(plugin.resolve_budget_ms(&clamped_req), 2_000);
    let mut inflated_req: Request = Request::default();
    inflated_req.set_path("/api/users".to_owned());
    put_req_header(&mut inflated_req, "x-request-timeout", "999999");
    assert_eq!(plugin.resolve_budget_ms(&inflated_req), 10_000);
    let mut report_req: Request = Request::default();
    report_req.set_path("/reports/monthly".to_owned());
    assert_eq!(plugin.resolve_budget_ms(&report_req), 60_000);
    let mut stream_req: Request = Request::default();
    stream_req.set_path("/stream/events".to_owned());
    assert_eq!(plugin.resolve_budget_ms(&stream_req), 0);
}

async fn test_sleep_u32(delay_ms: u64, value: u32) -> u32 {
    if delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
    }
    value
}

#[tokio::test]
async fn test_timeout_future_helper() {
    let mut ctx: Context = Context::default();
    ctx.set_attribute(
        ATTR_REQUEST_DEADLINE,
        RequestDeadline::from_instant(Instant::now(), 25),
    );
    let fast: Result<u32, TimeoutError> =
        TimeoutPlugin::timeout_future(&ctx, test_sleep_u32(0, 42)).await;
    assert_eq!(fast, Ok(42));
    let slow: Result<u32, TimeoutError> =
        TimeoutPlugin::timeout_future(&ctx, test_sleep_u32(120, 7)).await;
    assert_eq!(slow, Err(TimeoutError::DeadlineExceeded));
    let empty_ctx: Context = Context::default();
    let no_deadline: Result<u32, TimeoutError> =
        TimeoutPlugin::timeout_future(&empty_ctx, test_sleep_u32(0, 9)).await;
    assert_eq!(no_deadline, Ok(9));
    let mut expired_ctx: Context = Context::default();
    expired_ctx.set_attribute(
        ATTR_REQUEST_DEADLINE,
        RequestDeadline::from_instant(Instant::now(), 0),
    );
    let immediate_err: Result<u32, TimeoutError> =
        TimeoutPlugin::timeout_future(&expired_ctx, test_sleep_u32(0, 1)).await;
    assert_eq!(immediate_err, Err(TimeoutError::DeadlineExceeded));
}

#[test]
fn test_timeout_helpers_formatting_deadline_and_attrs() {
    assert_eq!(
        format!("{}", TimeoutError::DeadlineExceeded),
        ERR_DEADLINE_EXCEEDED
    );
    assert_eq!(normalize_prefix(""), "/");
    assert_eq!(normalize_prefix("///"), "/");
    assert_eq!(normalize_prefix("/api/"), "/api");
    assert_eq!(normalize_prefix("api/"), "/api");
    assert!(path_matches_prefix("/anything", "/"));
    assert!(path_matches_prefix("/api", "/api"));
    assert!(path_matches_prefix("/api/v1", "/api"));
    assert!(!path_matches_prefix("/apiv1", "/api"));
    assert!(!path_matches_prefix("/other", "/api"));
    assert_eq!(parse_ascii_u64(b""), None);
    assert_eq!(parse_ascii_u64(b"+"), None);
    assert_eq!(parse_ascii_u64(b"+42"), Some(42));
    assert_eq!(parse_ascii_u64(b"12x"), None);
    assert_eq!(parse_ascii_u64(b"999999999999999999999"), None);
    assert_eq!(parse_ascii_u64(b"18446744073709551616"), None);
    assert_eq!(TimeoutPlugin::parse_timeout_header_ms(""), None);
    assert_eq!(TimeoutPlugin::parse_timeout_header_ms("   "), None);
    assert_eq!(TimeoutPlugin::parse_timeout_header_ms("0"), None);
    assert_eq!(TimeoutPlugin::parse_timeout_header_ms("0ms"), None);
    assert_eq!(TimeoutPlugin::parse_timeout_header_ms("0s"), None);
    assert_eq!(TimeoutPlugin::parse_timeout_header_ms("250ms"), Some(250));
    assert_eq!(TimeoutPlugin::parse_timeout_header_ms("badms"), None);
    assert_eq!(TimeoutPlugin::parse_timeout_header_ms("bads"), None);
    assert_eq!(TimeoutPlugin::parse_timeout_header_ms("bad"), None);
    assert_eq!(TimeoutPlugin::parse_timeout_header_ms("1a2"), None);
    assert_eq!(
        TimeoutPlugin::parse_timeout_header_ms("999999999999999999999"),
        None
    );
    assert_eq!(
        TimeoutPlugin::parse_timeout_header_ms("18446744073709551616"),
        None
    );
    let mut buf: MaybeUninit<[u8; U64_STACK_BUF_LEN]> = MaybeUninit::uninit();
    assert_eq!(format_u64_decimal_stack(0, &mut buf), "0");
    assert_eq!(format_u64_decimal_stack(7, &mut buf), "7");
    assert_eq!(format_u64_decimal_stack(42, &mut buf), "42");
    assert_eq!(format_u64_decimal_stack(105, &mut buf), "105");
    assert_eq!(format_u64_decimal_stack(1234, &mut buf), "1234");
    assert_eq!(
        format_u64_decimal_stack(u64::MAX, &mut buf),
        "18446744073709551615"
    );
    let active_deadline: RequestDeadline = RequestDeadline::from_instant(Instant::now(), 5_000);
    assert!(!active_deadline.is_expired());
    assert!(active_deadline.elapsed() < Duration::from_secs(5));
    let zero_deadline: RequestDeadline = RequestDeadline::from_instant(Instant::now(), 0);
    assert!(zero_deadline.is_expired());
    let mut small_ctx: Context = Context::default();
    assert!(find_deadline_ref(&small_ctx).is_none());
    small_ctx.set_attribute("other", 1u32);
    assert!(find_deadline_ref(&small_ctx).is_none());
    TimeoutPlugin::put_deadline(&mut small_ctx, active_deadline);
    assert_eq!(find_deadline_ref(&small_ctx), Some(active_deadline));
    TimeoutPlugin::put_deadline(&mut small_ctx, zero_deadline);
    assert_eq!(find_deadline_ref(&small_ctx), Some(zero_deadline));
    let pinned_small: ArcAnySendSync = Arc::clone(
        small_ctx
            .get_attributes()
            .get(ATTR_REQUEST_DEADLINE_MAP_KEY)
            .unwrap(),
    );
    TimeoutPlugin::put_deadline(&mut small_ctx, active_deadline);
    drop(pinned_small);
    assert_eq!(find_deadline_ref(&small_ctx), Some(active_deadline));
    let _: Option<ArcAnySendSync> = small_ctx
        .get_mut_attributes()
        .insert(ATTR_REQUEST_DEADLINE_MAP_KEY.to_owned(), Arc::new(99u32));
    TimeoutPlugin::put_deadline(&mut small_ctx, zero_deadline);
    assert_eq!(find_deadline_ref(&small_ctx), Some(zero_deadline));
    let mut cap_ctx: Context = Context::default();
    cap_ctx.get_mut_attributes().reserve(32);
    cap_ctx.set_attribute("k1", 1u32);
    assert!(find_deadline_ref(&cap_ctx).is_none());
    TimeoutPlugin::put_deadline(&mut cap_ctx, active_deadline);
    assert_eq!(find_deadline_ref(&cap_ctx), Some(active_deadline));
    let mut big_ctx: Context = Context::default();
    big_ctx.set_attribute("a", 1u32);
    big_ctx.set_attribute("b", 2u32);
    big_ctx.set_attribute("c", 3u32);
    assert!(find_deadline_ref(&big_ctx).is_none());
    TimeoutPlugin::put_deadline(&mut big_ctx, active_deadline);
    assert_eq!(find_deadline_ref(&big_ctx), Some(active_deadline));
    TimeoutPlugin::put_deadline(&mut big_ctx, zero_deadline);
    assert_eq!(find_deadline_ref(&big_ctx), Some(zero_deadline));
    let pinned_big: ArcAnySendSync = Arc::clone(
        big_ctx
            .get_attributes()
            .get(ATTR_REQUEST_DEADLINE_MAP_KEY)
            .unwrap(),
    );
    TimeoutPlugin::put_deadline(&mut big_ctx, active_deadline);
    drop(pinned_big);
    assert_eq!(find_deadline_ref(&big_ctx), Some(active_deadline));
    let _: Option<ArcAnySendSync> = big_ctx
        .get_mut_attributes()
        .insert(ATTR_REQUEST_DEADLINE_MAP_KEY.to_owned(), Arc::new(77u32));
    TimeoutPlugin::put_deadline(&mut big_ctx, zero_deadline);
    assert_eq!(find_deadline_ref(&big_ctx), Some(zero_deadline));
}

#[test]
fn test_timeout_config_and_response_variants() {
    let mut empty_hdr_cfg: TimeoutConfig = TimeoutConfig::default()
        .with_default_timeout_ms(5_000)
        .with_honor_client_header(true);
    empty_hdr_cfg.set_client_header_name("   ".to_owned());
    let plugin_empty_hdr: TimeoutPlugin = TimeoutPlugin::new(empty_hdr_cfg);
    assert_eq!(
        plugin_empty_hdr.get_config().get_default_timeout_ms(),
        5_000
    );
    let mut req_with_hdr: Request = Request::default();
    put_req_header(&mut req_with_hdr, "x-request-timeout", "100ms");
    assert_eq!(plugin_empty_hdr.resolve_budget_ms(&req_with_hdr), 5_000);
    let no_honor_plugin: TimeoutPlugin = TimeoutPlugin::new(
        TimeoutConfig::default()
            .with_default_timeout_ms(5_000)
            .with_honor_client_header(false),
    );
    assert_eq!(no_honor_plugin.resolve_budget_ms(&req_with_hdr), 5_000);
    let default_plugin: TimeoutPlugin =
        TimeoutPlugin::new(TimeoutConfig::default().with_default_timeout_ms(5_000));
    let mut other_hdr_req: Request = Request::default();
    put_req_header(&mut other_hdr_req, "x-other", "1");
    assert_eq!(default_plugin.resolve_budget_ms(&other_hdr_req), 5_000);
    let mut empty_dq_req: Request = Request::default();
    let _: Option<VecDeque<String>> = empty_dq_req
        .get_mut_headers()
        .insert("x-request-timeout".to_owned(), VecDeque::new());
    assert_eq!(default_plugin.resolve_budget_ms(&empty_dq_req), 5_000);
    let mut invalid_hdr_req: Request = Request::default();
    put_req_header(&mut invalid_hdr_req, "x-request-timeout", "not-a-number");
    assert_eq!(default_plugin.resolve_budget_ms(&invalid_hdr_req), 5_000);
    let mut multi_hdr_req: Request = Request::default();
    put_req_header(&mut multi_hdr_req, "x-other", "1");
    put_req_header(&mut multi_hdr_req, "x-request-timeout", "1500");
    assert_eq!(default_plugin.resolve_budget_ms(&multi_hdr_req), 1_500);
    let mut cap_hdr_req: Request = Request::default();
    cap_hdr_req.get_mut_headers().reserve(32);
    put_req_header(&mut cap_hdr_req, "x-request-timeout", "1200");
    assert_eq!(default_plugin.resolve_budget_ms(&cap_hdr_req), 1_200);
    let mut ctx_no_expose: Context = Context::default();
    default_plugin.apply_response_hook(&mut ctx_no_expose);
    ctx_no_expose.set_attribute(
        ATTR_REQUEST_DEADLINE,
        RequestDeadline::from_instant(Instant::now(), 5_000),
    );
    default_plugin.apply_response_hook(&mut ctx_no_expose);
    assert!(
        ctx_no_expose
            .get_response()
            .try_get_header_back(HEADER_TIMEOUT_REMAINING_MS)
            .is_none()
    );
    let expose_plugin: TimeoutPlugin =
        TimeoutPlugin::new(TimeoutConfig::default().with_expose_remaining_header(true));
    let mut ctx_expose: Context = Context::default();
    ctx_expose.set_attribute(
        ATTR_REQUEST_DEADLINE,
        RequestDeadline::from_instant(Instant::now(), 5_000),
    );
    expose_plugin.apply_response_hook(&mut ctx_expose);
    assert!(
        ctx_expose
            .get_response()
            .try_get_header_back(HEADER_TIMEOUT_REMAINING_MS)
            .is_some()
    );
    expose_plugin.apply_response_hook(&mut ctx_expose);
    assert!(
        ctx_expose
            .get_response()
            .try_get_header_back(HEADER_TIMEOUT_REMAINING_MS)
            .is_some()
    );
    let _: Option<VecDeque<String>> = ctx_expose
        .get_mut_response()
        .get_mut_headers()
        .insert(HEADER_TIMEOUT_REMAINING_MS.to_owned(), VecDeque::new());
    expose_plugin.apply_response_hook(&mut ctx_expose);
    assert!(
        ctx_expose
            .get_response()
            .try_get_header_back(HEADER_TIMEOUT_REMAINING_MS)
            .is_some()
    );
    assert!(path_matches_prefix("/anything", "/"));
    assert!(path_matches_prefix("/api", "/api"));
    assert!(path_matches_prefix("/api/v1", "/api"));
    assert!(!path_matches_prefix("/a", "/api"));
    assert!(!path_matches_prefix("/apix", "/api"));
    assert!(!path_matches_prefix("/apx", "/api"));
    assert!(!path_matches_prefix("/xpi", "/api"));
    let mut ctx_expired: Context = Context::default();
    ctx_expired.set_attribute(
        ATTR_REQUEST_DEADLINE,
        RequestDeadline::from_instant(Instant::now(), 0),
    );
    expose_plugin.apply_response_hook(&mut ctx_expired);
    assert_eq!(
        ctx_expired.get_response().get_status_code(),
        HttpStatus::GatewayTimeout.code()
    );
}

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

#[tokio::test]
async fn test_timeout_hooks_uninitialized_and_initialized() {
    let (mut stream, client): (Stream, TcpStream) = make_test_stream().await;
    let mut ctx: Context = Context::default();
    assert!(TimeoutPlugin::get().is_none());
    assert_eq!(
        TimeoutRequestHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let req_hook_uninit: TimeoutRequestHook = TimeoutRequestHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        req_hook_uninit.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    assert_eq!(
        TimeoutResponseHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let resp_hook_uninit: TimeoutResponseHook =
        TimeoutResponseHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        resp_hook_uninit.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let _: &TimeoutPlugin = TimeoutPlugin::init(
        TimeoutConfig::default()
            .with_default_timeout_ms(5_000)
            .with_prefix_timeout("/off", 0)
            .with_expose_remaining_header(true),
    );
    assert!(TimeoutPlugin::get().is_some());
    let mut off_ctx: Context = Context::default();
    off_ctx.get_mut_request().set_path("/off/stream".to_owned());
    assert_eq!(
        TimeoutRequestHook::try_handle_sync(&mut stream, &mut off_ctx),
        Some(Status::Continue)
    );
    assert!(RequestDeadline::from_context(&off_ctx).is_none());
    let mut active_ctx: Context = Context::default();
    active_ctx.get_mut_request().set_path("/api".to_owned());
    let req_hook: TimeoutRequestHook = TimeoutRequestHook::new(&mut stream, &mut active_ctx).await;
    assert_eq!(
        req_hook.handle(&mut stream, &mut active_ctx).await,
        Status::Continue
    );
    assert!(RequestDeadline::from_context(&active_ctx).is_some());
    let resp_hook: TimeoutResponseHook =
        TimeoutResponseHook::new(&mut stream, &mut active_ctx).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut active_ctx).await,
        Status::Continue
    );
    assert!(
        active_ctx
            .get_response()
            .try_get_header_back(HEADER_TIMEOUT_REMAINING_MS)
            .is_some()
    );
    drop(stream);
    drop(client);
}

#[test]
fn test_wave14_branch_coverage() {
    assert_eq!(TimeoutPlugin::parse_timeout_header_ms("s"), None);
    assert_eq!(
        TimeoutPlugin::parse_timeout_header_ms("123456789012345678a0"),
        None
    );
    assert_eq!(
        TimeoutPlugin::parse_timeout_header_ms("18446744073709551615"),
        Some(u64::MAX)
    );
    let root_plugin: TimeoutPlugin = TimeoutPlugin::new(
        TimeoutConfig::default()
            .with_default_timeout_ms(5_000)
            .with_prefix_timeout("/long-prefix", 2_000)
            .with_prefix_timeout("/", 3_000)
            .with_expose_remaining_header(true),
    );
    let mut req_root: Request = Request::default();
    req_root.set_path("/x".to_owned());
    assert_eq!(root_plugin.resolve_budget_ms(&req_root), 3_000);
    let short_plugin: TimeoutPlugin = TimeoutPlugin::new(
        TimeoutConfig::default()
            .with_default_timeout_ms(5_000)
            .with_prefix_timeout("/api", 1_000)
            .with_expose_remaining_header(true),
    );
    let mut req_short: Request = Request::default();
    req_short.set_path("/".to_owned());
    assert_eq!(short_plugin.resolve_budget_ms(&req_short), 5_000);
    let mut req_large_hdrs: Request = Request::default();
    req_large_hdrs.set_path("/other".to_owned());
    for i in 0..20usize {
        req_large_hdrs
            .get_mut_headers()
            .insert(format!("x-h-{i}"), VecDeque::from(["1".to_owned()]));
    }
    req_large_hdrs.get_mut_headers().insert(
        DEFAULT_TIMEOUT_HEADER.to_owned(),
        VecDeque::from(["500ms".to_owned()]),
    );
    assert_eq!(short_plugin.resolve_budget_ms(&req_large_hdrs), 500);
    let mut large_ctx: Context = Context::default();
    for i in 0..20usize {
        large_ctx.set_attribute(format!("k_{i}"), i);
    }
    let d1: RequestDeadline = RequestDeadline::from_instant(Instant::now(), 5_000);
    let d2: RequestDeadline = RequestDeadline::from_instant(Instant::now(), 8_000);
    TimeoutPlugin::put_deadline(&mut large_ctx, d1);
    TimeoutPlugin::put_deadline(&mut large_ctx, d2);
    assert_eq!(find_deadline_ref(&large_ctx), Some(d2));
    let shared_large: ArcAnySendSync = Arc::clone(
        large_ctx
            .get_attributes()
            .get(ATTR_REQUEST_DEADLINE_MAP_KEY)
            .unwrap(),
    );
    TimeoutPlugin::put_deadline(&mut large_ctx, d1);
    drop(shared_large);
    large_ctx
        .get_mut_attributes()
        .insert(ATTR_REQUEST_DEADLINE_MAP_KEY.to_owned(), Arc::new(1u8));
    TimeoutPlugin::put_deadline(&mut large_ctx, d2);
    assert_eq!(find_deadline_ref(&large_ctx), Some(d2));
    for i in 0..20usize {
        large_ctx
            .get_mut_response()
            .set_header(format!("x-r-{i}"), "1");
    }
    large_ctx
        .get_mut_response()
        .set_header(HEADER_TIMEOUT_REMAINING_MS, "999");
    short_plugin.apply_response_hook(&mut large_ctx);
    assert!(
        large_ctx
            .get_response()
            .try_get_header_back(HEADER_TIMEOUT_REMAINING_MS)
            .is_some()
    );

    let two_char_plugin: TimeoutPlugin = TimeoutPlugin::new(
        TimeoutConfig::default()
            .with_default_timeout_ms(5_000)
            .with_prefix_timeout("/a", 1_500)
            .with_prefix_timeout("/b", 2_500),
    );
    let mut req_a: Request = Request::default();
    req_a.set_path("/a/item".to_owned());
    assert_eq!(two_char_plugin.resolve_budget_ms(&req_a), 1_500);
    let mut req_c: Request = Request::default();
    req_c.set_path("/c/item".to_owned());
    assert_eq!(two_char_plugin.resolve_budget_ms(&req_c), 5_000);
    assert_eq!(TimeoutPlugin::parse_timeout_header_ms("12a4"), None);
    assert_eq!(TimeoutPlugin::parse_timeout_header_ms("12/4"), None);
    assert_eq!(TimeoutPlugin::parse_timeout_header_ms("1000 "), Some(1_000));
    assert_eq!(TimeoutPlugin::parse_timeout_header_ms("ms"), None);
    assert_eq!(TimeoutPlugin::parse_timeout_header_ms("10 ms"), Some(10));
    let no_hdr_plugin: TimeoutPlugin = TimeoutPlugin::new(
        TimeoutConfig::default()
            .with_default_timeout_ms(5_000)
            .with_prefix_timeout("/api", 2_000)
            .with_honor_client_header(false),
    );
    let mut req_same_len: Request = Request::default();
    req_same_len.set_path("/other".to_owned());
    let same_len_hdr: String = "z".repeat(DEFAULT_TIMEOUT_HEADER.len());
    req_same_len
        .get_mut_headers()
        .insert(same_len_hdr, VecDeque::from(["100ms".to_owned()]));
    assert_eq!(no_hdr_plugin.resolve_budget_ms(&req_same_len), 5_000);
    assert_eq!(two_char_plugin.resolve_budget_ms(&req_same_len), 5_000);
    let mut same_len_ctx: Context = Context::default();
    let same_len_attr: String = "z".repeat(ATTR_REQUEST_DEADLINE_MAP_KEY.len());
    same_len_ctx
        .get_mut_attributes()
        .insert(same_len_attr, Arc::new(1u8));
    assert_eq!(find_deadline_ref(&same_len_ctx), None);
    TimeoutPlugin::put_deadline(&mut same_len_ctx, d1);
    let same_len_resp_hdr: String = "z".repeat(HEADER_TIMEOUT_REMAINING_MS.len());
    same_len_ctx
        .get_mut_response()
        .set_header("x-short", "1")
        .set_header(same_len_resp_hdr, "1");
    short_plugin.apply_response_hook(&mut same_len_ctx);
    assert!(
        same_len_ctx
            .get_response()
            .try_get_header_back(HEADER_TIMEOUT_REMAINING_MS)
            .is_some()
    );

    assert_eq!(TimeoutPlugin::parse_timeout_header_ms(" 0ms "), None);
    assert_eq!(TimeoutPlugin::parse_timeout_header_ms("50mx"), None);
    assert_eq!(TimeoutPlugin::parse_timeout_header_ms("s"), None);
    assert_eq!(TimeoutPlugin::parse_timeout_header_ms("as"), None);
    assert_eq!(TimeoutPlugin::parse_timeout_header_ms("1as"), None);
    assert_eq!(TimeoutPlugin::parse_timeout_header_ms("50ams"), None);
    assert_eq!(TimeoutPlugin::parse_timeout_header_ms("12s"), Some(12_000));
    assert_eq!(TimeoutPlugin::parse_timeout_header_ms("1234as"), None);
    assert_eq!(TimeoutPlugin::parse_timeout_header_ms("1234a"), None);
    assert_eq!(TimeoutPlugin::parse_timeout_header_ms("12a45"), None);
    assert_eq!(
        TimeoutPlugin::parse_timeout_header_ms("15000"),
        Some(15_000)
    );
    assert_eq!(
        TimeoutPlugin::parse_timeout_header_ms("123456"),
        Some(123_456)
    );
    assert_eq!(TimeoutPlugin::parse_timeout_header_ms("12345a"), None);
    assert!(path_matches_prefix_bytes(
        b"/api/v1/search/item",
        b"/api/v1/search"
    ));
    assert!(!path_matches_prefix_bytes(
        b"/api/v1/other1/item",
        b"/api/v1/search"
    ));
    assert!(path_matches_prefix_bytes(
        b"/very/long/prefix/path/sub",
        b"/very/long/prefix/path"
    ));
    assert!(!path_matches_prefix_bytes(
        b"/very/long/prefix/patx/sub",
        b"/very/long/prefix/path"
    ));
    let mut big_rem_hdrs: ResponseHeaders = ResponseHeaders::default();
    for i in 0..20usize {
        big_rem_hdrs.insert(format!("x-big-{i}"), VecDeque::from(["1".to_owned()]));
    }
    insert_remaining_header_cold(&mut big_rem_hdrs, "500");
    insert_remaining_header_cold(&mut big_rem_hdrs, "500");
    insert_remaining_header_cold(&mut big_rem_hdrs, "600");
    let mut empty_dq_hdrs: ResponseHeaders = ResponseHeaders::default();
    empty_dq_hdrs.insert(HEADER_TIMEOUT_REMAINING_MS.to_owned(), VecDeque::new());
    set_remaining_header_fast(&mut empty_dq_hdrs, "250");
    set_remaining_header_fast(&mut empty_dq_hdrs, "250");
    set_remaining_header_fast(&mut empty_dq_hdrs, "999");
    assert_eq!(
        empty_dq_hdrs
            .get(HEADER_TIMEOUT_REMAINING_MS)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("999")
    );
}
