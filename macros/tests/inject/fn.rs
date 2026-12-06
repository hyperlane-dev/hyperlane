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
