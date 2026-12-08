use super::*;

fn sample_handler() -> TokenStream {
    quote!(
        async fn handle(stream: &mut Stream, ctx: &mut Context) -> Status {
            Status::Continue
        }
    )
}

#[test]
fn ident_list_request_macros_cover_single_trailing_multi_and_errors() {
    let item: TokenStream = sample_handler();
    let ident_macros: [MacroHandlerWithAttrPosition; 10] = [
        request_body_macro,
        attributes_macro,
        try_get_task_panic_data_macro,
        task_panic_data_macro,
        try_get_request_error_data_macro,
        request_error_data_macro,
        route_params_macro,
        request_querys_macro,
        request_headers_macro,
        request_cookies_macro,
    ];
    for func in ident_macros {
        for attr in [quote!(a), quote!(a,), quote!(a, b)] {
            assert!(
                func(attr, item.clone(), Position::Prologue)
                    .to_string()
                    .contains("let a")
            );
        }
        for bad in [quote!(), quote!(a b)] {
            assert!(
                func(bad, item.clone(), Position::Prologue)
                    .to_string()
                    .contains("compile_error")
            );
        }
    }
    for func in [request_version_macro, request_path_macro] {
        for attr in [quote!(v1), quote!(v1,), quote!(v1, v2)] {
            assert!(
                func(attr, item.clone(), Position::Prologue)
                    .to_string()
                    .contains("let v1")
            );
        }
        for bad in [quote!(), quote!(v1 v2)] {
            assert!(
                func(bad, item.clone(), Position::Prologue)
                    .to_string()
                    .contains("compile_error")
            );
        }
    }
}

#[test]
fn json_body_and_attribute_request_macros_cover_all_branches() {
    let item: TokenStream = sample_handler();
    for func in [request_body_json_result_macro, request_body_json_macro] {
        for attr in [quote!(a: u32), quote!(a: u32,), quote!(a: u32, b: String)] {
            assert!(
                func(attr, item.clone(), Position::Prologue)
                    .to_string()
                    .contains("let a")
            );
        }
        for bad in [quote!(), quote!(a), quote!(a: u32 b: u64)] {
            assert!(
                func(bad, item.clone(), Position::Prologue)
                    .to_string()
                    .contains("compile_error")
            );
        }
    }
    for func in [try_get_attribute_macro, attribute_macro] {
        let fast_out: String = func(
            quote!("user_id" => uid: String),
            item.clone(),
            Position::Prologue,
        )
        .to_string();
        assert!(fast_out.contains("External(\\\"user_id\\\")"));
        let trailing_out: String =
            func(quote!("k1" => v1: u8,), item.clone(), Position::Prologue).to_string();
        assert!(trailing_out.contains("let v1"));
        let multi_fallback_out: String = func(
            quote!(
                KEY_CONST => k1: String,
                42 => k2: String,
                "__internal" => k3: String,
                "bad\nkey" => k4: String,
                "bad\"key" => k5: String,
                "bad\\key" => k6: String
            ),
            item.clone(),
            Position::Prologue,
        )
        .to_string();
        assert!(multi_fallback_out.contains("let k6"));
        for bad in [
            quote!(),
            quote!("k" => v),
            quote!("k" => v: u8 "k2" => v2: u8),
        ] {
            assert!(
                func(bad, item.clone(), Position::Prologue)
                    .to_string()
                    .contains("compile_error")
            );
        }
    }
}

#[test]
fn pair_request_macros_cover_route_query_header_and_cookie_paths() {
    let item: TokenStream = sample_handler();
    for func in [
        try_get_route_param_macro,
        route_param_macro,
        try_get_request_query_macro,
        request_query_macro,
    ] {
        for attr in [
            quote!("id" => id),
            quote!("id" => id,),
            quote!("id" => id, "name" => name),
        ] {
            assert!(
                func(attr, item.clone(), Position::Prologue)
                    .to_string()
                    .contains("let id")
            );
        }
        for bad in [quote!(), quote!("id"), quote!("a" => a "b" => b)] {
            assert!(
                func(bad, item.clone(), Position::Prologue)
                    .to_string()
                    .contains("compile_error")
            );
        }
    }
    for func in [try_get_request_header_macro, request_header_macro] {
        let static_out: String = func(
            quote!("X-Custom" => custom),
            item.clone(),
            Position::Prologue,
        )
        .to_string();
        assert!(static_out.contains("\"x-custom\""));
        let trailing_out: String =
            func(quote!("Host" => host,), item.clone(), Position::Prologue).to_string();
        assert!(trailing_out.contains("\"host\""));
        let dynamic_out: String = func(
            quote!(HOST => h1, 123 => h2),
            item.clone(),
            Position::Prologue,
        )
        .to_string();
        assert!(dynamic_out.contains("let h2"));
        for bad in [quote!(), quote!("k"), quote!("a" => a "b" => b)] {
            assert!(
                func(bad, item.clone(), Position::Prologue)
                    .to_string()
                    .contains("compile_error")
            );
        }
    }
    for func in [try_get_request_cookie_macro, request_cookie_macro] {
        let single_out: String =
            func(quote!("sid" => sid), item.clone(), Position::Prologue).to_string();
        assert!(!single_out.contains("find_values"));
        let trailing_out: String =
            func(quote!("sid" => sid,), item.clone(), Position::Prologue).to_string();
        assert!(!trailing_out.contains("find_values"));
        let multi_out: String = func(
            quote!("sid" => sid, "theme" => theme),
            item.clone(),
            Position::Prologue,
        )
        .to_string();
        assert!(multi_out.contains("find_values"));
        for bad in [quote!(), quote!("sid"), quote!("a" => a "b" => b)] {
            assert!(
                func(bad, item.clone(), Position::Prologue)
                    .to_string()
                    .contains("compile_error")
            );
        }
    }
}

#[test]
fn request_extractors_emit_empty_fast_paths_and_single_leak_multi_bindings() {
    let item: TokenStream = sample_handler();
    let attr_out: String = try_get_attribute_macro(
        quote!("user_id" => u: String, "role" => r: String),
        item.clone(),
        Position::Prologue,
    )
    .to_string();
    assert!(attr_out.contains("is_empty"));
    assert_eq!(attr_out.matches("get_attributes").count(), 1);
    let header_out: String = try_get_request_header_macro(
        quote!("X-A" => a, "X-B" => b),
        item.clone(),
        Position::Prologue,
    )
    .to_string();
    assert!(header_out.contains("is_empty"));
    assert_eq!(header_out.matches("get_headers").count(), 1);
    let query_out: String = try_get_request_query_macro(
        quote!("page" => p, "limit" => l),
        item.clone(),
        Position::Prologue,
    )
    .to_string();
    assert!(query_out.contains("is_empty"));
    assert_eq!(query_out.matches("get_querys").count(), 1);
    let route_param_out: String = try_get_route_param_macro(
        quote!("id" => id, "sub" => sub),
        item.clone(),
        Position::Prologue,
    )
    .to_string();
    assert!(route_param_out.contains("is_empty"));
    assert_eq!(route_param_out.matches("get_route_params").count(), 1);
    let single_cookie_out: String =
        try_get_request_cookie_macro(quote!("sid" => sid), item.clone(), Position::Prologue)
            .to_string();
    assert!(single_cookie_out.contains("find_value"));
    assert!(!single_cookie_out.contains("try_get_cookie"));
    for func in [
        request_body_macro,
        attributes_macro,
        route_params_macro,
        request_querys_macro,
        request_headers_macro,
        request_version_macro,
        request_path_macro,
    ] {
        let multi_out: String = func(quote!(a, b), item.clone(), Position::Prologue).to_string();
        assert_eq!(multi_out.matches("leak ()").count(), 1);
    }
}
