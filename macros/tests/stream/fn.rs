use super::*;

fn sample_handler() -> TokenStream {
    quote!(
        async fn handle(stream: &mut Stream, ctx: &mut Context) -> Status {
            let _x: usize = 1;
        }
    )
}

#[test]
fn stream_macros_cover_named_unnamed_and_all_error_paths() {
    let item: TokenStream = sample_handler();
    let no_stream: TokenStream = quote!(
        async fn handle(ctx: &mut Context) -> Status {}
    );
    let no_ctx: TokenStream = quote!(
        async fn handle(stream: &mut Stream) -> Status {}
    );
    let not_fn: TokenStream = quote!(
        struct Bad;
    );
    assert!(
        try_get_http_request_macro(quote!(), item.clone())
            .to_string()
            .contains("try_fill_http_request")
    );
    let http_named: String = try_get_http_request_macro(quote!(req), item.clone()).to_string();
    assert!(http_named.contains("try_fill_http_request"));
    assert!(http_named.contains("let req"));
    assert!(
        try_get_websocket_request_macro(quote!(), item.clone())
            .to_string()
            .contains("while let Ok (_body)")
    );
    let ws_named: String = try_get_websocket_request_macro(quote!(body), item.clone()).to_string();
    assert!(ws_named.contains("while let Ok (body)"));
    assert!(ws_named.contains("extend_from_slice"));
    assert!(!ws_named.contains("body . clone"));
    for func in [try_get_http_request_macro, try_get_websocket_request_macro] {
        assert!(
            func(quote!(a b), item.clone())
                .to_string()
                .contains("expected at most one parameter")
        );
        assert!(
            func(quote!(fn), item.clone())
                .to_string()
                .contains("compile_error")
        );
        assert!(
            func(quote!(), not_fn.clone())
                .to_string()
                .contains("compile_error")
        );
        assert!(
            func(quote!(), no_stream.clone())
                .to_string()
                .contains("compile_error")
        );
        assert!(
            func(quote!(), no_ctx.clone())
                .to_string()
                .contains("compile_error")
        );
    }
}
