use super::*;

async fn helper_hook(_stream: &mut Stream, _ctx: &mut Context) -> Status {
    Status::Continue
}

#[try_get_websocket_request]
async fn expand_ws_no_var(_stream: &mut Stream, _ctx: &mut Context) -> Status {}

#[try_get_websocket_request(body)]
async fn expand_ws_with_var(_stream: &mut Stream, _ctx: &mut Context) -> Status {
    let _len: usize = body.len();
}

#[try_get_http_request]
async fn expand_http_no_var(_stream: &mut Stream, _ctx: &mut Context) -> Status {}

#[try_get_http_request(req)]
async fn expand_http_with_var(_stream: &mut Stream, _ctx: &mut Context) -> Status {
    let _len: usize = req.get_body().len();
}

#[is_get_method]
#[is_post_method]
#[is_put_method]
#[is_delete_method]
#[is_patch_method]
#[is_head_method]
#[is_options_method]
#[is_connect_method]
#[is_trace_method]
#[is_unknown_method]
#[methods(get, post)]
async fn expand_methods(_stream: &mut Stream, _ctx: &mut Context) -> Status {
    Status::Continue
}

#[is_http0_9_version]
#[is_http1_0_version]
#[is_http1_1_version]
#[is_http2_version]
#[is_http3_version]
#[is_http1_1_or_higher_version]
#[is_http_version]
#[is_unknown_version]
async fn expand_versions(_stream: &mut Stream, _ctx: &mut Context) -> Status {
    Status::Continue
}

#[is_ws_upgrade_type]
#[is_h2c_upgrade_type]
#[is_tls_upgrade_type]
#[is_unknown_upgrade_type]
async fn expand_upgrades(_stream: &mut Stream, _ctx: &mut Context) -> Status {
    Status::Continue
}

#[response_status_code(200)]
#[response_reason_phrase("OK")]
#[response_header("x-one" => "1")]
#[response_body("ok")]
#[clear_response_headers]
#[response_version(HttpVersion::Http1_1)]
#[closed]
#[filter(true)]
#[reject(false)]
#[host("localhost")]
#[reject_host("blocked.local")]
#[referer("http://localhost")]
#[reject_referer("http://blocked.local")]
#[prologue_hooks(helper_hook)]
#[epilogue_hooks(helper_hook)]
#[try_send]
#[send]
#[try_flush]
#[flush]
async fn expand_response_and_flow(_stream: &mut Stream, _ctx: &mut Context) -> Status {
    Status::Continue
}

#[request_body(body)]
#[request_body_json_result(payload_res: ExpandPayload)]
#[request_body_json(payload: ExpandPayload)]
#[try_get_attribute("key" => attr_opt: String)]
#[attribute("key" => attr_val: String)]
#[attributes(all_attrs)]
#[try_get_task_panic_data(panic_opt)]
#[task_panic_data(panic_val)]
#[try_get_request_error_data(err_opt)]
#[request_error_data(err_val)]
#[try_get_route_param("id" => param_opt)]
#[route_param("id" => param_val)]
#[route_params(all_params)]
#[try_get_request_query("q" => query_opt)]
#[request_query("q" => query_val)]
#[request_querys(all_querys)]
#[try_get_request_header("X-Test" => hdr_opt)]
#[request_header("X-Test" => hdr_val)]
#[request_headers(all_hdrs)]
#[try_get_request_cookie("sid" => cookie_opt)]
#[request_cookie("sid" => cookie_val)]
#[request_cookies(all_cookies)]
#[request_version(req_ver)]
#[request_path(req_path)]
async fn expand_request_extractors(_stream: &mut Stream, _ctx: &mut Context) -> Status {
    let _used: [usize; 24] = [
        body.len(),
        usize::from(payload_res.is_ok()),
        payload.name.len(),
        usize::from(attr_opt.is_some()),
        attr_val.len(),
        all_attrs.len(),
        usize::from(panic_opt.is_some()),
        size_of_val(&panic_val),
        usize::from(err_opt.is_some()),
        size_of_val(&err_val),
        usize::from(param_opt.is_some()),
        param_val.len(),
        all_params.len(),
        usize::from(query_opt.is_some()),
        query_val.len(),
        all_querys.len(),
        usize::from(hdr_opt.is_some()),
        hdr_val.len(),
        all_hdrs.len(),
        usize::from(cookie_opt.is_some()),
        cookie_val.len(),
        all_cookies.len(),
        usize::from(req_ver.is_http()),
        req_path.len(),
    ];
    Status::Continue
}

#[hyperlane(server: Server, cfg: ServerConfig)]
#[import(::core::fmt::Write)]
fn expand_hyperlane_and_import() -> (Server, ServerConfig) {
    let mut buf: String = String::new();
    let _written: fmt::Result = buf.write_str("ok");
    (server, cfg)
}

fn expand_context_macro(ctx: &mut Context) -> usize {
    let ctx_ref: &Context = unsafe { context!(ctx) };
    let ctx_mut: &mut Context = unsafe { context!(ctx: &mut Context) };
    ctx_ref.get_request().get_body().len() + ctx_mut.get_request().get_body().len()
}

#[test]
fn all_exported_macros_expand_and_register() {
    let (_server, _cfg): (Server, ServerConfig) = expand_hyperlane_and_import();
    let mut ctx: Context = Context::default();
    assert_eq!(expand_context_macro(&mut ctx), 0);
    assert_eq!(ExpandRoute::__HYPERLANE_ROUTE_PATH, "/expand");
    let endpoints: Vec<&'static OpenApiEndpointMeta> =
        OpenApiEndpointMeta::collect_openapi_endpoints();
    assert!(
        endpoints
            .iter()
            .any(|meta: &&OpenApiEndpointMeta| meta.get_path() == "/expand")
    );
    assert_eq!(CreateOrderReq::OPENAPI_SCHEMA_NAME, "CreateOrderReq");
    assert_eq!(OrderResp::OPENAPI_SCHEMA_NAME, "OrderResp");
    let sample_req: CreateOrderReq = CreateOrderReq {
        item_name: String::from("book"),
        quantity: 2,
        note: Some(String::from("rush")),
    };
    let sample_resp: OrderResp = OrderResp {
        order_id: 7,
        accepted: true,
    };
    assert_eq!(sample_req.item_name.len() + sample_req.quantity as usize, 6);
    assert!(sample_req.note.is_some());
    assert_eq!(sample_resp.order_id, 7);
    assert!(sample_resp.accepted);
    let req_schema: Value = from_str(CreateOrderReq::OPENAPI_SCHEMA_JSON).unwrap();
    assert_eq!(req_schema["type"], "object");
    assert_eq!(req_schema["properties"]["itemName"]["type"], "string");
    assert_eq!(req_schema["properties"]["quantity"]["type"], "integer");
    assert_eq!(req_schema["required"], json!(["itemName", "quantity"]));
    let status_schema: Value = from_str(OrderStatus::OPENAPI_SCHEMA_JSON).unwrap();
    assert_eq!(status_schema["type"], "string");
    assert_eq!(
        status_schema["enum"],
        json!(["pending_review", "confirmed"])
    );
    let _statuses: [OrderStatus; 2] = [OrderStatus::PendingReview, OrderStatus::Confirmed];
    let doc_str: String = OpenApiEndpointMeta::render_openapi_json("Orders API", "1.0.0");
    let doc: Value = from_str(&doc_str).unwrap();
    assert_eq!(doc["openapi"], "3.1.0");
    let post_op: &Value = &doc["paths"]["/orders/{org_id}"]["post"];
    assert_eq!(post_op["summary"], "Create order");
    assert_eq!(
        post_op["requestBody"]["content"]["application/json"]["schema"]["properties"]["itemName"]["type"],
        "string"
    );
    assert_eq!(
        post_op["responses"]["201"]["content"]["application/json"]["schema"]["properties"]["order_id"]
            ["type"],
        "integer"
    );
    let _refs: [*const (); 9] = [
        expand_ws_no_var as *const (),
        expand_ws_with_var as *const (),
        expand_http_no_var as *const (),
        expand_http_with_var as *const (),
        expand_methods as *const (),
        expand_versions as *const (),
        expand_upgrades as *const (),
        expand_response_and_flow as *const (),
        expand_request_extractors as *const (),
    ];
}

#[prologue_macros(
    response_status_code(201),
    response_reason_phrase("Created"),
    response_version(HttpVersion::Http1_1),
    response_header("x-a" => "1"),
    response_header("x-b" => "2"),
    response_header("x-c", "3"),
    response_body("fused-ok")
)]
fn run_fused_response(_stream: &mut Stream, ctx: &mut Context) -> usize {
    ctx.get_response().get_body().len()
}

#[prologue_macros(
    try_get_request_cookie("sid" => sid),
    try_get_request_cookie("theme" => theme),
    try_get_request_cookie("missing" => missing)
)]
fn run_fused_cookies(
    _stream: &mut Stream,
    ctx: &mut Context,
) -> (Option<String>, Option<String>, Option<String>) {
    (sid, theme, missing)
}

#[request_cookie("sid" => sid, "theme" => theme)]
fn run_required_cookies(_stream: &mut Stream, ctx: &mut Context) -> (String, String) {
    (sid, theme)
}

#[try_get_attribute("u" => u: String, "r" => r: String)]
#[try_get_route_param("id" => id, "sub" => sub)]
#[try_get_request_query("p" => p, "l" => l)]
#[try_get_request_header("X-One" => h1, "X-Two" => h2)]
fn run_multi_extractors(_stream: &mut Stream, ctx: &mut Context) -> [Option<String>; 8] {
    let p_first: Option<String> = p.and_then(|mut q: VecDeque<String>| q.pop_front());
    let l_first: Option<String> = l.and_then(|mut q: VecDeque<String>| q.pop_front());
    [u, r, id, sub, p_first, l_first, h1, h2]
}

#[test]
fn runtime_fused_chains_cookies_and_extractors_behave_identically() {
    let rt: Runtime = Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let (server_res, _client_res): (
            io::Result<(TcpStream, SocketAddr)>,
            io::Result<TcpStream>,
        ) = join!(listener.accept(), TcpStream::connect(addr));
        let (tcp_stream, _peer): (TcpStream, SocketAddr) = server_res.unwrap();
        let mut stream: Stream = Stream::new(tcp_stream, RequestConfig::default(), false);
        let mut ctx: Context = Context::default();
        let body_len: usize = run_fused_response(&mut stream, &mut ctx);
        assert_eq!(body_len, 8);
        assert_eq!(ctx.get_response().get_status_code(), 201);
        assert_eq!(ctx.get_response().get_reason_phrase(), "Created");
        assert_eq!(ctx.get_response().get_header_back("x-a"), "1");
        assert_eq!(ctx.get_response().get_header_back("x-b"), "2");
        assert_eq!(ctx.get_response().get_header_back("x-c"), "3");
        assert_eq!(ctx.get_response().get_body().as_slice(), b"fused-ok");
        let mut empty_ctx: Context = Context::default();
        assert_eq!(
            run_fused_cookies(&mut stream, &mut empty_ctx),
            (None, None, None)
        );
        assert_eq!(
            run_multi_extractors(&mut stream, &mut empty_ctx),
            [None, None, None, None, None, None, None, None]
        );
        let panic_res: Result<(), Box<dyn Any + Send>> = catch_unwind(AssertUnwindSafe(|| {
            let mut missing_ctx: Context = Context::default();
            let _vals: (String, String) = run_required_cookies(&mut stream, &mut missing_ctx);
        }));
        assert!(panic_res.is_err());
        let mut one_hdr_ctx: Context = Context::default();
        one_hdr_ctx.get_mut_request().get_mut_headers().insert(
            String::from("cookie"),
            VecDeque::from([String::from("sid=abc; theme=dark")]),
        );
        assert_eq!(
            run_fused_cookies(&mut stream, &mut one_hdr_ctx),
            (Some(String::from("abc")), Some(String::from("dark")), None)
        );
        assert_eq!(
            run_required_cookies(&mut stream, &mut one_hdr_ctx),
            (String::from("abc"), String::from("dark"))
        );
        let mut multi_hdr_ctx: Context = Context::default();
        multi_hdr_ctx.get_mut_request().get_mut_headers().insert(
            String::from("cookie"),
            VecDeque::from([String::from("sid=s1"), String::from("theme=light")]),
        );
        assert_eq!(
            run_fused_cookies(&mut stream, &mut multi_hdr_ctx),
            (Some(String::from("s1")), Some(String::from("light")), None)
        );
        let mut pop_ctx: Context = Context::default();
        pop_ctx.set_attribute("u", String::from("alice"));
        pop_ctx
            .get_mut_route_params()
            .insert(String::from("id"), String::from("42"));
        pop_ctx
            .get_mut_request()
            .get_mut_querys()
            .insert(String::from("p"), VecDeque::from([String::from("1")]));
        pop_ctx
            .get_mut_request()
            .get_mut_headers()
            .insert(String::from("x-one"), VecDeque::from([String::from("v1")]));
        assert_eq!(
            run_multi_extractors(&mut stream, &mut pop_ctx),
            [
                Some(String::from("alice")),
                None,
                Some(String::from("42")),
                None,
                Some(String::from("1")),
                None,
                Some(String::from("v1")),
                None
            ]
        );
    });
}
