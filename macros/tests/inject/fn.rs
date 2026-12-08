use super::*;

fn sample_handler() -> TokenStream {
    quote!(
        async fn handle(stream: &mut Stream, ctx: &mut Context) -> Status {
            Status::Continue
        }
    )
}

#[test]
fn prologue_macros_covers_all_meta_forms_handlers_and_batching() {
    let item: TokenStream = sample_handler();
    assert!(
        prologue_macros_macro(quote!(123), item.clone())
            .to_string()
            .contains("compile_error")
    );
    assert!(
        prologue_macros_macro(quote!(), item.clone())
            .to_string()
            .contains("Status :: Continue")
    );
    assert!(
        prologue_macros_macro(quote!(::a::b), item.clone())
            .to_string()
            .contains(MACRO_PATH_SHOULD_HAVE_IDENTIFIER)
    );
    assert!(
        prologue_macros_macro(quote!(::a::b(x)), item.clone())
            .to_string()
            .contains(MACRO_PATH_SHOULD_HAVE_IDENTIFIER)
    );
    assert!(
        prologue_macros_macro(quote!(foo = "bar"), item.clone())
            .to_string()
            .contains(UNSUPPORTED_MACRO_FORMAT)
    );
    assert!(
        prologue_macros_macro(quote!(closed(extra)), item.clone())
            .to_string()
            .contains("does not take attributes")
    );
    assert!(
        prologue_macros_macro(quote!(unknown_custom_macro), item.clone())
            .to_string()
            .contains("Unsupported macro: unknown_custom_macro")
    );
    assert!(
        prologue_macros_macro(quote!(try_get_http_request), item.clone())
            .to_string()
            .contains("try_fill_http_request")
    );
    assert!(
        prologue_macros_macro(quote!(closed, filter(true)), item.clone())
            .to_string()
            .contains("set_closed")
    );
    let single_set: String =
        prologue_macros_macro(quote!(response_header("a" => "1")), item.clone()).to_string();
    assert!(single_set.contains("set_header"));
    let non_batch_variants: String = prologue_macros_macro(
        quote!(
            response_body("hi"),
            response_header("a", "1"),
            response_header(bad)
        ),
        item.clone(),
    )
    .to_string();
    assert!(non_batch_variants.contains("compile_error"));
    let start_batch: String = prologue_macros_macro(
        quote!(
            response_header("a" => "1"),
            response_header("b" => "2")
        ),
        item.clone(),
    )
    .to_string();
    assert!(start_batch.contains("set_headers_batch"));
    let mid_batch: String = prologue_macros_macro(
        quote!(
            closed,
            response_header("a" => "1"),
            response_header("b" => "2")
        ),
        item,
    )
    .to_string();
    assert!(mid_batch.contains("set_headers_batch"));
    assert!(mid_batch.contains("set_closed"));
}

#[test]
fn epilogue_macros_covers_errors_empty_single_and_batch_boundaries() {
    let item: TokenStream = sample_handler();
    assert!(
        epilogue_macros_macro(quote!(123), item.clone())
            .to_string()
            .contains("compile_error")
    );
    assert!(
        epilogue_macros_macro(quote!(), item.clone())
            .to_string()
            .contains("Status :: Continue")
    );
    let single_set: String =
        epilogue_macros_macro(quote!(response_header("a" => "1")), item.clone()).to_string();
    assert!(single_set.contains("set_header"));
    let end_batch: String = epilogue_macros_macro(
        quote!(
            response_header("a" => "1"),
            response_header("b" => "2")
        ),
        item.clone(),
    )
    .to_string();
    assert!(end_batch.contains("set_headers_batch"));
    let prefix_batch: String = epilogue_macros_macro(
        quote!(
            response_header("a" => "1"),
            response_header("b" => "2"),
            closed
        ),
        item,
    )
    .to_string();
    assert!(prefix_batch.contains("set_headers_batch"));
    assert!(prefix_batch.contains("set_closed"));
}

#[test]
fn prologue_and_epilogue_macros_fuse_response_chains_and_multi_cookie_scans() {
    let item: TokenStream = sample_handler();
    let fused_resp: String = prologue_macros_macro(
        quote!(
            is_get_method,
            response_status_code(200),
            response_reason_phrase("OK"),
            response_header("a" => "1"),
            response_header("b" => "2"),
            response_header("c", "3"),
            response_body("ok")
        ),
        item.clone(),
    )
    .to_string();
    assert_eq!(fused_resp.matches("get_mut_response").count(), 1);
    assert!(!fused_resp.contains("leak_mut"));
    assert!(fused_resp.contains("set_headers_batch"));
    assert!(fused_resp.contains("add_header"));
    assert!(fused_resp.contains("set_body"));
    let fused_epilogue: String = epilogue_macros_macro(
        quote!(
            response_status_code(201),
            clear_response_headers,
            response_version(HttpVersion::Http1_1),
            response_header("x" => "1"),
            response_body("done")
        ),
        item.clone(),
    )
    .to_string();
    assert_eq!(fused_epilogue.matches("get_mut_response").count(), 1);
    assert!(!fused_epilogue.contains("leak_mut"));
    let fused_try_cookies: String = prologue_macros_macro(
        quote!(
            try_get_request_cookie("sid" => sid),
            try_get_request_cookie("theme" => theme)
        ),
        item.clone(),
    )
    .to_string();
    assert_eq!(fused_try_cookies.matches("get_headers").count(), 1);
    assert!(fused_try_cookies.contains("find_values"));
    let fused_req_cookies: String = prologue_macros_macro(
        quote!(
            request_cookie("sid" => sid),
            request_cookie("theme" => theme)
        ),
        item.clone(),
    )
    .to_string();
    assert_eq!(fused_req_cookies.matches("get_headers").count(), 1);
    assert!(fused_req_cookies.contains("find_values"));
    let immut_ctx_item: TokenStream = quote!(
        async fn handle(stream: &mut Stream, ctx: &Context) -> Status {
            Status::Continue
        }
    );
    let immut_resp: String = prologue_macros_macro(
        quote!(response_status_code(200), response_body("ok")),
        immut_ctx_item,
    )
    .to_string();
    assert_eq!(immut_resp.matches("leak_mut").count(), 1);
    let dynamic_resp: String = prologue_macros_macro(
        quote!(response_body(ctx.get_request().get_body())),
        item.clone(),
    )
    .to_string();
    assert!(dynamic_resp.contains("leak_mut"));
    let dyn_header_chain: String = prologue_macros_macro(
        quote!(
            response_header(dyn_key => "v1"),
            response_header("k2" => dyn_val)
        ),
        item.clone(),
    )
    .to_string();
    assert!(dyn_header_chain.contains("leak_mut"));
    assert!(dyn_header_chain.contains("set_headers_batch"));
    let prologue_cookie_edges: String = prologue_macros_macro(
        quote!(
            closed,
            try_get_request_cookie("c1" => c1),
            request_cookie("c2" => c2),
            closed
        ),
        item.clone(),
    )
    .to_string();
    assert!(prologue_cookie_edges.contains("find_value"));
    assert!(!prologue_cookie_edges.contains("find_values"));
    let epilogue_cookie_edges: String = epilogue_macros_macro(
        quote!(
            try_get_request_cookie("a" => a),
            try_get_request_cookie("b" => b),
            request_cookie("c" => c),
            closed,
            try_get_request_cookie("d" => d)
        ),
        item,
    )
    .to_string();
    assert!(epilogue_cookie_edges.contains("find_values"));
    assert!(epilogue_cookie_edges.contains("set_closed"));
}
