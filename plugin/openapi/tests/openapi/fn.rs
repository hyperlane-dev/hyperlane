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

fn set_req_headers(req: &mut Request, key: &str, values: &[&str]) {
    let list: VecDeque<String> = values.iter().map(|v: &&str| (*v).to_owned()).collect();
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(key.to_owned(), list);
}

#[test]
fn test_openapi_macro_inventory_discovery_and_core_render() {
    inventory::submit! {
        OpenApiEndpointMeta::new("/inventory-items/{id}", &["GET"], "Inventory item")
            .with_operation_id(None)
            .with_parameters(&[
                OpenApiParamMeta::new("id", "path", false, Some("Numeric item ID")),
                OpenApiParamMeta::new("id", "query", false, None),
                OpenApiParamMeta::new("filter", "query", false, None),
                OpenApiParamMeta::new("filter", "query", false, None),
                OpenApiParamMeta::new("filter", "query", true, Some("Merged filter")),
            ])
            .with_request_body_content_type(Some("application/json"))
            .with_request_body_schema(Some("{\"type\":\"object\",\"properties\":{\"x\":{\"type\":\"integer\"}}}"))
            .with_responses(&[
                OpenApiResponseMeta::new(200, "OK", Some("application/json"))
                    .with_schema(Some("{\"type\":\"string\"}")),
                OpenApiResponseMeta::new(202, "Accepted", Some("application/json"))
                    .with_schema(Some("not-valid-json")),
            ])
    }
    inventory::submit! {
        OpenApiEndpointMeta::new("/inventory-empty", &["GET"], "Empty responses")
            .with_responses(&[])
    }
    let spec: OpenApiSpec = OpenApiSpec::from_inventory("Macro API", "1.2.3");
    let user_ops: &BTreeMap<String, OpenApiOperation> =
        spec.get_paths().get("/macro-users/{id}").unwrap();
    let get_user: &OpenApiOperation = user_ops.get("get").unwrap();
    assert_eq!(get_user.get_summary(), "Fetch user profile by numeric ID");
    assert_eq!(
        get_user.try_get_description().as_deref(),
        Some("Returns the serialized user record for the given identifier.")
    );
    assert_eq!(
        get_user.try_get_operation_id().as_deref(),
        Some("MacroUserRoute")
    );
    assert_eq!(get_user.get_tags(), &vec!["users".to_owned()]);
    assert!(
        get_user
            .get_parameters()
            .iter()
            .any(|p: &OpenApiParameter| {
                p.get_name() == "id" && p.get_location() == "path" && p.get_required()
            })
    );
    assert!(
        get_user
            .get_parameters()
            .iter()
            .any(|p: &OpenApiParameter| {
                p.get_name() == "expand" && p.get_location() == "query" && !p.get_required()
            })
    );
    assert!(
        get_user
            .get_parameters()
            .iter()
            .any(|p: &OpenApiParameter| {
                p.get_name() == "x-trace-id" && p.get_location() == "header" && !p.get_required()
            })
    );
    assert!(
        get_user
            .get_parameters()
            .iter()
            .any(|p: &OpenApiParameter| {
                p.get_name() == "session" && p.get_location() == "cookie" && !p.get_required()
            })
    );
    assert!(get_user.get_responses().contains_key("200"));
    assert!(get_user.get_responses().contains_key("404"));
    let order_ops: &BTreeMap<String, OpenApiOperation> =
        spec.get_paths().get("/macro-orders").unwrap();
    let post_order: &OpenApiOperation = order_ops.get("post").unwrap();
    assert_eq!(post_order.get_summary(), "Create a new order");
    assert!(post_order.get_deprecated());
    assert!(post_order.try_get_request_body().is_some());
    assert!(post_order.get_responses().contains_key("201"));
    let inv_ops: &BTreeMap<String, OpenApiOperation> =
        spec.get_paths().get("/inventory-items/{id}").unwrap();
    let get_inv: &OpenApiOperation = inv_ops.get("get").unwrap();
    assert!(get_inv.try_get_operation_id().is_none());
    assert!(get_inv.get_responses().contains_key("200"));
    let id_path: &OpenApiParameter = get_inv
        .get_parameters()
        .iter()
        .find(|p: &&OpenApiParameter| p.get_name() == "id" && p.get_location() == "path")
        .unwrap();
    assert!(id_path.get_required());
    assert_eq!(
        id_path.try_get_description().as_deref(),
        Some("Numeric item ID")
    );
    let filter_param: &OpenApiParameter = get_inv
        .get_parameters()
        .iter()
        .find(|p: &&OpenApiParameter| p.get_name() == "filter" && p.get_location() == "query")
        .unwrap();
    assert!(filter_param.get_required());
    assert_eq!(
        filter_param.try_get_description().as_deref(),
        Some("Merged filter")
    );
    let raw_json: String = OpenApiEndpointMeta::render_openapi_json("Core API", "9.9.9");
    assert!(raw_json.contains("\"openapi\":\"3.1.0\""));
    assert!(raw_json.contains("\"/macro-users/{id}\""));
    assert!(raw_json.contains("\"/macro-orders\""));
    assert!(raw_json.contains("\"deprecated\":true"));
}

#[test]
fn test_openapi_spec_serialization_html_escape_and_etag_matching() {
    let spec: OpenApiSpec = OpenApiSpec::new("Orders & <API> \"v2\" 'pro'", "2.1.0")
        .with_description("High-throughput order processing service")
        .with_server("https://api.example.com")
        .with_operation(
            "/orders/{id}",
            "GET",
            OpenApiOperation::new("Fetch order by ID")
                .with_tag("orders")
                .with_request_body("application/json")
                .with_parameter("id", "path", true)
                .with_response(200, "Order found")
                .with_response(404, "Order not found"),
        );
    let config: OpenApiConfig = OpenApiConfig::from_spec(spec)
        .with_spec_path("/custom/openapi.json")
        .with_docs_path(Some("/custom/docs".to_owned()));
    let plugin: OpenApiPlugin = OpenApiPlugin::new(config);
    let etag: &str = plugin.get_spec_etag();
    assert!(etag.starts_with('"'));
    let spec_wire: String = String::from_utf8(plugin.get_spec_wire().to_vec()).unwrap();
    assert!(spec_wire.starts_with("HTTP/1.1 200 OK"));
    assert!(spec_wire.contains("\"openapi\":\"3.1.0\""));
    assert!(spec_wire.contains("/orders/{id}"));
    let docs_wire: String = String::from_utf8(plugin.get_docs_wire().to_vec()).unwrap();
    assert!(docs_wire.starts_with("HTTP/1.1 200 OK"));
    assert!(docs_wire.contains("text/html"));
    assert!(docs_wire.contains("&amp;"));
    assert!(docs_wire.contains("&lt;API&gt;"));
    assert!(docs_wire.contains("&quot;v2&quot;"));
    assert!(docs_wire.contains("&#39;pro&#39;"));
    assert!(docs_wire.contains("/custom/openapi.json"));
    let empty_req: Request = Request::default();
    assert!(!matches_spec_etag(&empty_req, etag));
    let mut no_inm_req: Request = Request::default();
    set_req_headers(&mut no_inm_req, "accept", &["application/json"]);
    assert!(!matches_spec_etag(&no_inm_req, etag));
    let mut exact_ws_req: Request = Request::default();
    let exact_ws_val: String = format!(" \t{etag}\t ");
    set_req_headers(&mut exact_ws_req, IF_NONE_MATCH, &[exact_ws_val.as_str()]);
    assert!(matches_spec_etag(&exact_ws_req, etag));
    let mut wildcard_req: Request = Request::default();
    set_req_headers(&mut wildcard_req, IF_NONE_MATCH, &[" * "]);
    assert!(matches_spec_etag(&wildcard_req, etag));
    let mut only_ws_req: Request = Request::default();
    set_req_headers(&mut only_ws_req, IF_NONE_MATCH, &[" \t "]);
    assert!(!matches_spec_etag(&only_ws_req, etag));
    let mut empty_val_req: Request = Request::default();
    set_req_headers(&mut empty_val_req, IF_NONE_MATCH, &[""]);
    assert!(!matches_spec_etag(&empty_val_req, etag));
    let mut short_req: Request = Request::default();
    set_req_headers(&mut short_req, IF_NONE_MATCH, &["x"]);
    assert!(!matches_spec_etag(&short_req, etag));
    let mut weak_match_req: Request = Request::default();
    let weak_val: String = format!("W/{etag}");
    set_req_headers(&mut weak_match_req, IF_NONE_MATCH, &[weak_val.as_str()]);
    assert!(matches_spec_etag(&weak_match_req, etag));
    let mut unclosed_quote_req: Request = Request::default();
    set_req_headers(&mut unclosed_quote_req, IF_NONE_MATCH, &["\"unclosed"]);
    assert!(!matches_spec_etag(&unclosed_quote_req, etag));
    let mut single_mismatch_req: Request = Request::default();
    set_req_headers(
        &mut single_mismatch_req,
        IF_NONE_MATCH,
        &["\"different-etag\""],
    );
    assert!(!matches_spec_etag(&single_mismatch_req, etag));
    let mut comma_match_req: Request = Request::default();
    let comma_val: String = format!("\"other\", {etag}");
    set_req_headers(&mut comma_match_req, IF_NONE_MATCH, &[comma_val.as_str()]);
    assert!(matches_spec_etag(&comma_match_req, etag));
    let mut multi_header_req: Request = Request::default();
    set_req_headers(&mut multi_header_req, IF_NONE_MATCH, &["\"other\"", etag]);
    assert!(matches_spec_etag(&multi_header_req, etag));
}

#[tokio::test]
async fn test_openapi_plugin_request_paths_and_global_hook() {
    let (mut stream, mut client): (Stream, TcpStream) = make_test_stream().await;
    let mut uninit_ctx: Context = Context::default();
    assert!(OpenApiPlugin::get().is_none());
    assert_eq!(
        OpenapiHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let uninit_hook: OpenapiHook = OpenapiHook::new(&mut stream, &mut uninit_ctx).await;
    assert_eq!(
        uninit_hook.handle(&mut stream, &mut uninit_ctx).await,
        Status::Continue
    );
    let no_docs_plugin: OpenApiPlugin =
        OpenApiPlugin::new(OpenApiConfig::default().with_docs_path(None));
    let mut no_docs_ctx: Context = Context::default();
    no_docs_ctx.get_mut_request().set_method(Method::Get);
    no_docs_ctx.get_mut_request().set_path("/docs".to_owned());
    assert_eq!(
        no_docs_plugin.try_handle_sync_request(&mut no_docs_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        no_docs_plugin
            .handle_request(&mut stream, &mut no_docs_ctx)
            .await,
        Status::Continue
    );
    let mut post_ctx: Context = Context::default();
    post_ctx.get_mut_request().set_method(Method::Post);
    post_ctx
        .get_mut_request()
        .set_path(DEFAULT_SPEC_PATH.to_owned());
    assert_eq!(
        no_docs_plugin.try_handle_sync_request(&mut post_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        no_docs_plugin
            .handle_request(&mut stream, &mut post_ctx)
            .await,
        Status::Continue
    );
    let mut head_other_ctx: Context = Context::default();
    head_other_ctx.get_mut_request().set_method(Method::Head);
    head_other_ctx
        .get_mut_request()
        .set_path("/unrelated".to_owned());
    assert_eq!(
        no_docs_plugin.try_handle_sync_request(&mut head_other_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        no_docs_plugin
            .handle_request(&mut stream, &mut head_other_ctx)
            .await,
        Status::Continue
    );
    let global: &'static OpenApiPlugin = OpenApiPlugin::init(OpenApiConfig::default());
    assert!(OpenApiPlugin::get().is_some());
    let mut spec_200_ctx: Context = Context::default();
    spec_200_ctx.get_mut_request().set_method(Method::Get);
    spec_200_ctx
        .get_mut_request()
        .set_path(DEFAULT_SPEC_PATH.to_owned());
    assert_eq!(
        OpenapiHook::try_handle_sync(&mut stream, &mut spec_200_ctx),
        None
    );
    let hook_200: OpenapiHook = OpenapiHook::new(&mut stream, &mut spec_200_ctx).await;
    assert_eq!(
        hook_200.handle(&mut stream, &mut spec_200_ctx).await,
        Status::Reject
    );
    let resp_200: String = read_available(&mut client).await;
    assert!(resp_200.starts_with("HTTP/1.1 200 OK"));
    let mut spec_304_ctx: Context = Context::default();
    spec_304_ctx.get_mut_request().set_method(Method::Head);
    spec_304_ctx
        .get_mut_request()
        .set_path(DEFAULT_SPEC_PATH.to_owned());
    set_req_headers(
        spec_304_ctx.get_mut_request(),
        IF_NONE_MATCH,
        &[global.get_spec_etag()],
    );
    assert_eq!(
        OpenapiHook::try_handle_sync(&mut stream, &mut spec_304_ctx),
        None
    );
    let hook_304: OpenapiHook = OpenapiHook::new(&mut stream, &mut spec_304_ctx).await;
    assert_eq!(
        hook_304.handle(&mut stream, &mut spec_304_ctx).await,
        Status::Reject
    );
    let resp_304: String = read_available(&mut client).await;
    assert!(resp_304.starts_with("HTTP/1.1 304 Not Modified"));
    let mut docs_ctx: Context = Context::default();
    docs_ctx.get_mut_request().set_method(Method::Get);
    docs_ctx
        .get_mut_request()
        .set_path(DEFAULT_DOCS_PATH.to_owned());
    assert_eq!(
        OpenapiHook::try_handle_sync(&mut stream, &mut docs_ctx),
        None
    );
    let hook_docs: OpenapiHook = OpenapiHook::new(&mut stream, &mut docs_ctx).await;
    assert_eq!(
        hook_docs.handle(&mut stream, &mut docs_ctx).await,
        Status::Reject
    );
    let resp_docs: String = read_available(&mut client).await;
    assert!(resp_docs.starts_with("HTTP/1.1 200 OK"));
    assert!(resp_docs.contains("text/html"));
    let mut miss_docs_ctx: Context = Context::default();
    miss_docs_ctx.get_mut_request().set_method(Method::Get);
    miss_docs_ctx
        .get_mut_request()
        .set_path("/not-docs".to_owned());
    assert_eq!(
        OpenapiHook::try_handle_sync(&mut stream, &mut miss_docs_ctx),
        Some(Status::Continue)
    );
    let mut direct_spec_200_ctx: Context = Context::default();
    direct_spec_200_ctx
        .get_mut_request()
        .set_method(Method::Get);
    direct_spec_200_ctx
        .get_mut_request()
        .set_path(DEFAULT_SPEC_PATH.to_owned());
    let _: Option<ArcAnySendSync> = direct_spec_200_ctx
        .get_mut_attributes()
        .insert("unrelated".to_owned(), Arc::new(1u8));
    let direct_hook_1: OpenapiHook = OpenapiHook::new(&mut stream, &mut direct_spec_200_ctx).await;
    assert_eq!(
        direct_hook_1
            .handle(&mut stream, &mut direct_spec_200_ctx)
            .await,
        Status::Reject
    );
    let direct_resp_1: String = read_available(&mut client).await;
    assert!(direct_resp_1.starts_with("HTTP/1.1 200 OK"));
    let mut direct_spec_304_ctx: Context = Context::default();
    direct_spec_304_ctx
        .get_mut_request()
        .set_method(Method::Head);
    direct_spec_304_ctx
        .get_mut_request()
        .set_path(DEFAULT_SPEC_PATH.to_owned());
    set_req_headers(
        direct_spec_304_ctx.get_mut_request(),
        IF_NONE_MATCH,
        &[global.get_spec_etag()],
    );
    let direct_hook_2: OpenapiHook = OpenapiHook::new(&mut stream, &mut direct_spec_304_ctx).await;
    assert_eq!(
        direct_hook_2
            .handle(&mut stream, &mut direct_spec_304_ctx)
            .await,
        Status::Reject
    );
    let direct_resp_2: String = read_available(&mut client).await;
    assert!(direct_resp_2.starts_with("HTTP/1.1 304 Not Modified"));
    let mut direct_docs_ctx: Context = Context::default();
    direct_docs_ctx.get_mut_request().set_method(Method::Get);
    direct_docs_ctx
        .get_mut_request()
        .set_path(DEFAULT_DOCS_PATH.to_owned());
    let direct_hook_3: OpenapiHook = OpenapiHook::new(&mut stream, &mut direct_docs_ctx).await;
    assert_eq!(
        direct_hook_3
            .handle(&mut stream, &mut direct_docs_ctx)
            .await,
        Status::Reject
    );
    let direct_resp_3: String = read_available(&mut client).await;
    assert!(direct_resp_3.starts_with("HTTP/1.1 200 OK"));
    let mut direct_miss_ctx: Context = Context::default();
    direct_miss_ctx.get_mut_request().set_method(Method::Get);
    direct_miss_ctx
        .get_mut_request()
        .set_path("/not-matched".to_owned());
    let direct_hook_4: OpenapiHook = OpenapiHook::new(&mut stream, &mut direct_miss_ctx).await;
    assert_eq!(
        direct_hook_4
            .handle(&mut stream, &mut direct_miss_ctx)
            .await,
        Status::Continue
    );
    let mut head_spec_ctx: Context = Context::default();
    head_spec_ctx.get_mut_request().set_method(Method::Head);
    head_spec_ctx
        .get_mut_request()
        .set_path(DEFAULT_SPEC_PATH.to_owned());
    assert_eq!(
        global.handle_request(&mut stream, &mut head_spec_ctx).await,
        Status::Reject
    );
    let head_spec_resp: String = read_available(&mut client).await;
    assert!(head_spec_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(head_spec_resp.ends_with("\r\n\r\n"));
    let mut head_docs_ctx: Context = Context::default();
    head_docs_ctx.get_mut_request().set_method(Method::Head);
    head_docs_ctx
        .get_mut_request()
        .set_path(DEFAULT_DOCS_PATH.to_owned());
    assert_eq!(
        global.handle_request(&mut stream, &mut head_docs_ctx).await,
        Status::Reject
    );
    let head_docs_resp: String = read_available(&mut client).await;
    assert!(head_docs_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(head_docs_resp.ends_with("\r\n\r\n"));
    let mut h2_spec_200_ctx: Context = Context::default();
    h2_spec_200_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_version(HttpVersion::Http2)
        .set_path(DEFAULT_SPEC_PATH.to_owned());
    assert_eq!(
        global
            .handle_request(&mut stream, &mut h2_spec_200_ctx)
            .await,
        Status::Reject
    );
    let h2_spec_200_resp: String = read_available(&mut client).await;
    assert!(h2_spec_200_resp.contains("3.1.0"));
    let mut h2_spec_304_ctx: Context = Context::default();
    h2_spec_304_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_version(HttpVersion::Http2)
        .set_path(DEFAULT_SPEC_PATH.to_owned());
    set_req_headers(
        h2_spec_304_ctx.get_mut_request(),
        IF_NONE_MATCH,
        &[global.get_spec_etag()],
    );
    assert_eq!(
        global
            .handle_request(&mut stream, &mut h2_spec_304_ctx)
            .await,
        Status::Reject
    );
    let h2_spec_304_resp: String = read_available(&mut client).await;
    assert!(h2_spec_304_resp.starts_with("HTTP/1.1 304 Not Modified"));
    let mut h2_docs_ctx: Context = Context::default();
    h2_docs_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_version(HttpVersion::Http2)
        .set_path(DEFAULT_DOCS_PATH.to_owned());
    assert_eq!(
        global.handle_request(&mut stream, &mut h2_docs_ctx).await,
        Status::Reject
    );
    let h2_docs_resp: String = read_available(&mut client).await;
    assert!(h2_docs_resp.contains("text/html"));

    let spec_etag: String = global.get_spec_etag().to_owned();
    let mut reuse_ctx: Context = Context::default();
    reuse_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_version(HttpVersion::Http1_1)
        .set_path(DEFAULT_SPEC_PATH.to_owned());
    set_req_headers(
        reuse_ctx.get_mut_request(),
        IF_NONE_MATCH,
        &[spec_etag.as_str()],
    );
    assert_eq!(
        OpenapiHook::try_handle_sync(&mut stream, &mut reuse_ctx),
        None
    );
    assert_eq!(
        OpenapiHook::try_handle_sync(&mut stream, &mut reuse_ctx),
        None
    );

    let wrong_same_len: String = format!("W/\"{}\"", "0".repeat(spec_etag.len() - 2));
    let x_prefix: String = format!("X/{spec_etag}");
    let backslash_prefix: String = format!("W\\{spec_etag}");
    let weak_match: String = format!("W/{spec_etag}");
    let tail_comma_match: String = format!("\"0123456789abcdef01\", {spec_etag}");
    let multi_star: String = "\"0000000000000000\", *".to_owned();
    let multi_weak: String = format!("\"0000000000000000\", {weak_match}");
    let multi_bad_weak: String = "\"0000000000000000\", W\\bad".to_owned();
    let multi_bad_token: String = "\"0000000000000000\", bad".to_owned();

    let mut req: Request = Request::default();
    set_req_headers(&mut req, IF_NONE_MATCH, &["*"]);
    assert!(matches_spec_etag(&req, &spec_etag));
    set_req_headers(&mut req, IF_NONE_MATCH, &[wrong_same_len.as_str()]);
    assert!(!matches_spec_etag(&req, &spec_etag));
    set_req_headers(&mut req, IF_NONE_MATCH, &[x_prefix.as_str()]);
    assert!(!matches_spec_etag(&req, &spec_etag));
    set_req_headers(&mut req, IF_NONE_MATCH, &[backslash_prefix.as_str()]);
    assert!(!matches_spec_etag(&req, &spec_etag));
    set_req_headers(&mut req, IF_NONE_MATCH, &["unquoted"]);
    assert!(!matches_spec_etag(&req, &spec_etag));
    set_req_headers(&mut req, IF_NONE_MATCH, &[tail_comma_match.as_str()]);
    assert!(matches_spec_etag(&req, &spec_etag));
    set_req_headers(&mut req, IF_NONE_MATCH, &[multi_star.as_str()]);
    assert!(matches_spec_etag(&req, &spec_etag));
    set_req_headers(&mut req, IF_NONE_MATCH, &[multi_weak.as_str()]);
    assert!(matches_spec_etag(&req, &spec_etag));
    set_req_headers(&mut req, IF_NONE_MATCH, &[multi_bad_weak.as_str()]);
    assert!(!matches_spec_etag(&req, &spec_etag));
    set_req_headers(&mut req, IF_NONE_MATCH, &[multi_bad_token.as_str()]);
    assert!(!matches_spec_etag(&req, &spec_etag));

    assert_eq!(
        html_escape("a&b<c>d\"e'f"),
        "a&amp;b&lt;c&gt;d&quot;e&#39;f"
    );
    assert_eq!(
        html_escape("0123456789abcdef0123>mid<end"),
        "0123456789abcdef0123&gt;mid&lt;end"
    );

    assert_eq!(find_byte_simd(b"abcdefghij", b','), None);
    assert_eq!(find_byte_simd(b"abcd,efghij", b','), Some(4));

    let long_spec: String = format!("/{}", "s".repeat(64));
    let long_cfg: OpenApiConfig = OpenApiConfig::default()
        .with_spec_path(long_spec.clone())
        .with_docs_path(Some("/".to_owned()));
    let long_plugin: OpenApiPlugin = OpenApiPlugin::new(long_cfg);
    assert!(long_plugin.may_match_openapi_path(&long_spec));
    assert!(long_plugin.may_match_openapi_path("/"));
    let no_docs_cfg: OpenApiConfig = OpenApiConfig::default().with_docs_path(None);
    let no_docs_plugin: OpenApiPlugin = OpenApiPlugin::new(no_docs_cfg);
    assert!(!no_docs_plugin.may_match_openapi_path(&long_spec));
    assert!(!no_docs_plugin.may_match_openapi_path("/"));
    let mut no_docs_ctx: Context = Context::default();
    no_docs_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/oxxxxxxxxxxx".to_owned());
    assert_eq!(
        no_docs_plugin.try_handle_sync_request(&mut no_docs_ctx),
        Some(Status::Continue)
    );
    let mut near_docs_ctx: Context = Context::default();
    near_docs_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/dxxx".to_owned());
    assert_eq!(
        global.try_handle_sync_request(&mut near_docs_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        global.handle_request(&mut stream, &mut near_docs_ctx).await,
        Status::Continue
    );
    assert_eq!(
        no_docs_plugin
            .handle_request(&mut stream, &mut no_docs_ctx)
            .await,
        Status::Continue
    );

    let mut big_req: Request = Request::default();
    for i in 0..20usize {
        set_req_headers(&mut big_req, &format!("x-h-{i}"), &["1"]);
    }
    set_req_headers(&mut big_req, IF_NONE_MATCH, &[spec_etag.as_str()]);
    assert!(matches_spec_etag(&big_req, &spec_etag));

    let mut big_ctx: Context = Context::default();
    for i in 0..20usize {
        big_ctx.set_attribute(format!("a-{i}"), i);
    }
    stash_openapi_wire_kind(&mut big_ctx, OPENAPI_WIRE_SPEC_200);
    stash_openapi_wire_kind(&mut big_ctx, OPENAPI_WIRE_SPEC_304);
    assert_eq!(
        take_openapi_wire_kind(&mut big_ctx),
        Some(OPENAPI_WIRE_SPEC_304)
    );
    let mut small_hdr_req: Request = Request::default();
    set_req_headers(
        &mut small_hdr_req,
        &"x".repeat(IF_NONE_MATCH.len()),
        &["\"etag\""],
    );
    assert!(!matches_spec_etag(&small_hdr_req, &spec_etag));
    let mut small_wire_ctx: Context = Context::default();
    small_wire_ctx
        .get_mut_attributes()
        .insert("z".to_owned(), Arc::new(1u8));
    small_wire_ctx
        .get_mut_attributes()
        .insert("y".repeat(ATTR_OPENAPI_WIRE_MAP_KEY.len()), Arc::new(1u8));
    assert!(take_openapi_wire_kind(&mut small_wire_ctx).is_none());
    stash_openapi_wire_kind(&mut small_wire_ctx, OPENAPI_WIRE_SPEC_200);
    stash_openapi_wire_kind(&mut small_wire_ctx, OPENAPI_WIRE_DOCS_200);
    assert_eq!(
        take_openapi_wire_kind(&mut small_wire_ctx),
        Some(OPENAPI_WIRE_DOCS_200)
    );
    assert!(take_openapi_wire_kind(&mut small_wire_ctx).is_none());
    let mut wrong_type_ctx: Context = Context::default();
    wrong_type_ctx
        .get_mut_attributes()
        .insert(ATTR_OPENAPI_WIRE_MAP_KEY.to_owned(), Arc::new(1u8));
    stash_openapi_wire_kind(&mut wrong_type_ctx, OPENAPI_WIRE_SPEC_200);
    assert_eq!(
        take_openapi_wire_kind(&mut wrong_type_ctx),
        Some(OPENAPI_WIRE_SPEC_200)
    );
}
