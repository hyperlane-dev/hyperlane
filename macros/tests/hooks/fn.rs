use super::*;

fn sample_handler() -> TokenStream {
    quote!(
        async fn handle(stream: &mut Stream, ctx: &mut Context) -> Status {
            Status::Continue
        }
    )
}

fn sample_struct() -> TokenStream {
    quote!(
        struct SampleHook;
    )
}

#[test]
fn closed_and_flush_macros_expand_in_both_positions() {
    let item: TokenStream = sample_handler();
    assert!(
        closed_macro(item.clone(), Position::Prologue)
            .to_string()
            .contains("set_closed (true)")
    );
    assert!(
        try_flush_macro(item.clone(), Position::Prologue)
            .to_string()
            .contains("try_flush")
    );
    assert!(
        flush_macro(item, Position::Epilogue)
            .to_string()
            .contains("flush () . await")
    );
}

#[test]
fn filter_and_reject_macros_expand_and_validate_attributes() {
    let item: TokenStream = sample_handler();
    assert!(
        filter_macro(quote!(true), item.clone(), Position::Prologue)
            .to_string()
            .contains("if ! (true)")
    );
    assert!(
        filter_macro(quote!(fn), item.clone(), Position::Prologue)
            .to_string()
            .contains("compile_error")
    );
    assert!(
        reject_macro(quote!(false), item.clone(), Position::Prologue)
            .to_string()
            .contains("if false")
    );
    assert!(
        reject_macro(quote!(fn), item, Position::Prologue)
            .to_string()
            .contains("compile_error")
    );
}

#[test]
fn host_and_referer_macros_support_single_trailing_multi_and_errors() {
    let item: TokenStream = sample_handler();
    for attr in [quote!("a"), quote!("a",), quote!("a", "b")] {
        assert!(
            host_macro(attr.clone(), item.clone(), Position::Prologue)
                .to_string()
                .contains("get_host")
        );
        assert!(
            reject_host_macro(attr.clone(), item.clone(), Position::Prologue)
                .to_string()
                .contains("get_host")
        );
        assert!(
            referer_macro(attr.clone(), item.clone(), Position::Prologue)
                .to_string()
                .contains("REFERER")
        );
        assert!(
            reject_referer_macro(attr, item.clone(), Position::Prologue)
                .to_string()
                .contains("REFERER")
        );
    }
    for bad in [quote!(), quote!("a" "b")] {
        assert!(
            host_macro(bad.clone(), item.clone(), Position::Prologue)
                .to_string()
                .contains("compile_error")
        );
        assert!(
            reject_host_macro(bad.clone(), item.clone(), Position::Prologue)
                .to_string()
                .contains("compile_error")
        );
        assert!(
            referer_macro(bad.clone(), item.clone(), Position::Prologue)
                .to_string()
                .contains("compile_error")
        );
        assert!(
            reject_referer_macro(bad, item.clone(), Position::Prologue)
                .to_string()
                .contains("compile_error")
        );
    }
}

#[test]
fn struct_registration_macros_expand_and_reject_invalid_inputs() {
    let item: TokenStream = sample_struct();
    let bad_item: TokenStream = sample_handler();
    let registrations: [fn(TokenStream, TokenStream) -> TokenStream; 4] = [
        task_panic_macro,
        request_error_macro,
        request_middleware_macro,
        response_middleware_macro,
    ];
    for func in registrations {
        assert!(
            func(quote!(), item.clone())
                .to_string()
                .contains("inventory :: submit !")
        );
        assert!(
            func(quote!(10), item.clone())
                .to_string()
                .contains("Some (10isize)")
        );
        assert!(
            func(quote!(fn), item.clone())
                .to_string()
                .contains("compile_error")
        );
        assert!(
            func(quote!(), bad_item.clone())
                .to_string()
                .contains("compile_error")
        );
    }
    let route_out: String = route_macro(quote!("/items"), item.clone()).to_string();
    assert!(route_out.contains("__HYPERLANE_ROUTE_PATH"));
    assert!(route_out.contains("HookType :: Route"));
    assert!(
        route_macro(quote!(), item)
            .to_string()
            .contains("compile_error")
    );
    assert!(
        route_macro(quote!("/items"), bad_item)
            .to_string()
            .contains("compile_error")
    );
}

#[test]
fn hook_list_hyperlane_and_import_macros_cover_all_branches() {
    let item: TokenStream = sample_handler();
    assert!(
        prologue_hooks_macro(quote!(h1, h2), item.clone(), Position::Prologue)
            .to_string()
            .contains("h2 (stream , ctx) . await")
    );
    assert!(
        prologue_hooks_macro(quote!(fn), item.clone(), Position::Prologue)
            .to_string()
            .contains("compile_error")
    );
    assert!(
        epilogue_hooks_macro(quote!(h1, h2), item.clone(), Position::Epilogue)
            .to_string()
            .contains("h1 (stream , ctx) . await")
    );
    assert!(
        epilogue_hooks_macro(quote!(fn), item.clone(), Position::Epilogue)
            .to_string()
            .contains("compile_error")
    );
    let server_out: String = hyperlane_macro(quote!(server: Server), item.clone()).to_string();
    assert!(server_out.contains("handle_hook"));
    let cfg_out: String = hyperlane_macro(quote!(cfg: ServerConfig,), item.clone()).to_string();
    assert!(!cfg_out.contains("handle_hook"));
    let both_out: String =
        hyperlane_macro(quote!(server: Server, cfg: ServerConfig), item.clone()).to_string();
    assert!(both_out.contains("ServerConfig :: default"));
    for bad_attr in [quote!(), quote!(server), quote!(a: A b: B)] {
        assert!(
            hyperlane_macro(bad_attr, item.clone())
                .to_string()
                .contains("compile_error")
        );
    }
    assert!(
        hyperlane_macro(quote!(server: Server), sample_struct())
            .to_string()
            .contains("compile_error")
    );
    assert!(
        import_macro(quote!(::std::fmt::Write), item.clone())
            .to_string()
            .contains("use :: std :: fmt :: Write as _ ;")
    );
    assert!(
        import_macro(quote!(123), item)
            .to_string()
            .contains("compile_error")
    );
    assert!(
        import_macro(quote!(::std::fmt::Write), sample_struct())
            .to_string()
            .contains("compile_error")
    );
}

#[test]
fn method_upgrade_version_and_context_macros_cover_all_variants() {
    let item: TokenStream = sample_handler();
    assert!(
        methods_macro(quote!(get, post), item.clone(), Position::Prologue)
            .to_string()
            .contains("is_post")
    );
    assert!(
        methods_macro(quote!(), item.clone(), Position::Prologue)
            .to_string()
            .contains("compile_error")
    );
    let method_handlers: [MacroHandlerPosition; 10] = [
        is_get_method_handler,
        is_post_method_handler,
        is_put_method_handler,
        is_delete_method_handler,
        is_patch_method_handler,
        is_head_method_handler,
        is_options_method_handler,
        is_connect_method_handler,
        is_trace_method_handler,
        is_unknown_method_handler,
    ];
    for handler in method_handlers {
        assert!(
            handler(item.clone(), Position::Prologue)
                .to_string()
                .contains("get_method")
        );
    }
    let upgrade_handlers: [MacroHandlerPosition; 4] = [
        is_ws_upgrade_type_macro,
        is_h2c_upgrade_type_macro,
        is_tls_upgrade_type_macro,
        is_unknown_upgrade_type_macro,
    ];
    for handler in upgrade_handlers {
        assert!(
            handler(item.clone(), Position::Prologue)
                .to_string()
                .contains("_upgrade_type")
        );
    }
    let version_handlers: [MacroHandlerPosition; 8] = [
        is_http0_9_version_macro,
        is_http1_0_version_macro,
        is_http1_1_version_macro,
        is_http2_version_macro,
        is_http3_version_macro,
        is_http1_1_or_higher_version_macro,
        is_http_version_macro,
        is_unknown_version_macro,
    ];
    for handler in version_handlers {
        assert!(
            handler(item.clone(), Position::Prologue)
                .to_string()
                .contains("get_version")
        );
    }
    assert_eq!(context_macro(quote!(ctx)).to_string(), "ctx . leak ()");
    assert_eq!(
        context_macro(quote!(ctx: &Context)).to_string(),
        "ctx . leak ()"
    );
    assert_eq!(
        context_macro(quote!(ctx: &mut Context)).to_string(),
        "ctx . leak_mut ()"
    );
    assert_eq!(
        context_macro(quote!(ctx: Context)).to_string(),
        "ctx . leak ()"
    );
    assert!(
        context_macro(quote!(123))
            .to_string()
            .contains("compile_error")
    );
    assert!(
        context_macro(quote!(ctx:))
            .to_string()
            .contains("compile_error")
    );
}

#[test]
fn host_referer_and_single_method_emit_direct_fast_paths() {
    let item: TokenStream = sample_handler();
    let host_lit: String =
        host_macro(quote!("example.com"), item.clone(), Position::Prologue).to_string();
    assert!(!host_lit.contains("AsRef"));
    let referer_lit: String = referer_macro(
        quote!("https://example.com"),
        item.clone(),
        Position::Prologue,
    )
    .to_string();
    assert!(referer_lit.contains("is_empty"));
    assert!(!referer_lit.contains("AsRef"));
    let reject_ref_lit: String =
        reject_referer_macro(quote!("https://evil.com"), item.clone(), Position::Prologue)
            .to_string();
    assert!(reject_ref_lit.contains("is_empty"));
    assert!(!reject_ref_lit.contains("AsRef"));
    let single_method: String = methods_macro(quote!(get), item, Position::Prologue).to_string();
    assert!(!single_method.contains("__hyperlane_method"));
    assert!(single_method.contains("is_get"));
}
