use super::*;

fn sample_handler() -> TokenStream {
    quote!(
        async fn handle(stream: &mut Stream, ctx: &mut Context) -> Status {
            Status::Continue
        }
    )
}

#[test]
fn response_macros_cover_all_valid_and_error_paths() {
    let item: TokenStream = sample_handler();
    assert!(
        response_status_code_macro(quote!(201), item.clone(), Position::Prologue)
            .to_string()
            .contains("set_status_code")
    );
    assert!(
        response_status_code_macro(quote!(fn), item.clone(), Position::Prologue)
            .to_string()
            .contains("compile_error")
    );
    assert!(
        response_reason_phrase_macro(quote!("Created"), item.clone(), Position::Prologue)
            .to_string()
            .contains("set_reason_phrase")
    );
    assert!(
        response_reason_phrase_macro(quote!(fn), item.clone(), Position::Prologue)
            .to_string()
            .contains("compile_error")
    );
    assert!(
        response_header_macro(quote!("x-k" => "v"), item.clone(), Position::Prologue)
            .to_string()
            .contains("set_header")
    );
    assert!(
        response_header_macro(quote!("x-k", "v"), item.clone(), Position::Prologue)
            .to_string()
            .contains("add_header")
    );
    assert!(
        response_header_macro(quote!(dyn_key => "v"), item.clone(), Position::Prologue)
            .to_string()
            .contains("leak_mut")
    );
    for bad in [quote!("x-k" "v"), quote!(), quote!("x-k" => fn)] {
        assert!(
            response_header_macro(bad, item.clone(), Position::Prologue)
                .to_string()
                .contains("compile_error")
        );
    }
    assert!(
        response_body_macro(quote!("ok"), item.clone(), Position::Prologue)
            .to_string()
            .contains("set_body")
    );
    assert!(
        response_body_macro(quote!(fn), item.clone(), Position::Prologue)
            .to_string()
            .contains("compile_error")
    );
    assert!(
        clear_response_headers_macro(item.clone(), Position::Prologue)
            .to_string()
            .contains("clear_headers")
    );
    assert!(
        response_version_macro(
            quote!(HttpVersion::Http1_1),
            item.clone(),
            Position::Prologue
        )
        .to_string()
        .contains("set_version")
    );
    assert!(
        response_version_macro(quote!(fn), item, Position::Prologue)
            .to_string()
            .contains("compile_error")
    );
}

#[test]
fn send_macros_cover_empty_expression_and_invalid_attributes() {
    let item: TokenStream = sample_handler();
    assert!(
        try_send_macro(quote!(), item.clone(), Position::Epilogue)
            .to_string()
            .contains("try_send_response")
    );
    assert!(
        try_send_macro(quote!("data"), item.clone(), Position::Epilogue)
            .to_string()
            .contains("try_send (\"data\")")
    );
    assert!(
        try_send_macro(quote!(fn), item.clone(), Position::Epilogue)
            .to_string()
            .contains("compile_error")
    );
    assert!(
        send_macro(quote!(), item.clone(), Position::Epilogue)
            .to_string()
            .contains("try_send_response")
    );
    assert!(
        send_macro(quote!("data"), item.clone(), Position::Epilogue)
            .to_string()
            .contains("send (\"data\")")
    );
    assert!(
        send_macro(quote!(fn), item, Position::Epilogue)
            .to_string()
            .contains("compile_error")
    );
}
