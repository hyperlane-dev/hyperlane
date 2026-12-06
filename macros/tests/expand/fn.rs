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
    let endpoints: Vec<&'static OpenApiEndpointMeta> = collect_openapi_endpoints();
    assert!(
        endpoints
            .iter()
            .any(|meta: &&OpenApiEndpointMeta| meta.get_path() == "/expand")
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
